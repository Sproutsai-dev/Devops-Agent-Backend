"""Starts, resumes and reports agent-loop runs: fixes, proactive investigations and post-deploy watches.

Each run is a document in the remediations collection the console polls. The loop itself (act, observe, re-plan,
self-checks, deploy watch, rollback, lessons) is app/agentic/loop.py.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Optional

from langgraph.types import Command

from app.decide.context import ChatContextStore
from app.decide.slots import make_chat_model
from app.decide.store import DocStore, default_store, now_iso
from app.graphs.checkpoint import checkpointer
from app.agentic import grants as grant_store
from app.agentic.loop import build_agent_graph
from app.graphs.tools import ConsoleExecutor, Executor

logger = logging.getLogger(__name__)

REMEDIATIONS = "remediations"
# Fields of the loop state copied onto the remediation document the console reads.
_SHOWN = ("mode", "title", "incident", "round", "commands", "rounds", "stop_reason", "checks", "watch", "rollback", "lessons", "review", "team", "plan", "peer", "calls")
TERMINAL = {"fixed", "stopped", "investigated", "healthy", "unverified", "rolled_back", "rollback_failed", "regressed", "aborted"}
_WORKING = ("running", "watching", "stopping")
# Longer than any single step or agent call: a loop that has not moved for this long after a start has no process.
_INTERRUPTED_AFTER_SECONDS = 1800


class RemediationError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class _LazyStore:
    """The loop's view of the store: resolved on every call, so a store chosen later (Mongo) is the one used."""

    def __init__(self, owner: "Remediations") -> None:
        self._owner = owner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._owner.store, name)


class Remediations:
    def __init__(self, store: Optional[DocStore] = None, executor: Optional[Executor] = None, model: Any = "auto", saver: Any = None, background: bool = True, sleep: Any = None) -> None:
        self._store = store
        self.executor = executor or ConsoleExecutor()
        self._model = make_chat_model() if model == "auto" else model
        self.background = background
        self.on_finish: Any = None
        self.graph = build_agent_graph(_with_local_reads(self.executor), self._model, self._record, saver if saver is not None else checkpointer(), store=_LazyStore(self), sleep=sleep or time.sleep)

    @property
    def store(self) -> DocStore:
        return self._store or default_store()

    def _record(self, state: dict[str, Any]) -> None:
        rid = state.get("remediation_id")
        if not rid:
            return
        current = self.store.get(REMEDIATIONS, rid) or {}
        if current.get("status") == "aborted":
            return
        body = {k: v for k, v in current.items() if k not in {"_id", "version", "created_at", "updated_at"}}
        status = state.get("status") or body.get("status") or "running"
        body.update({k: state.get(k) for k in _SHOWN if state.get(k) is not None})
        body.update(
            {
                "status": status,
                "round": state.get("round", 0),
                "commands": state.get("commands", 0),
                "rounds": state.get("rounds") or [],
                "stop_reason": state.get("stop_reason", ""),
                "pending_steps": state.get("planned") if status in {"awaiting_approval", "needs_review"} else [],
            }
        )
        if status in TERMINAL:
            body["finished_at"] = now_iso()
        self.store.put(REMEDIATIONS, rid, body)
        if status in TERMINAL:
            chat_id = body.get("chat_id")
            if chat_id:
                def mutate(ctx: dict[str, Any]) -> None:
                    if status in {"fixed", "rolled_back", "healthy"}:
                        ctx["last_failure"] = None
                ChatContextStore(self.store).update(chat_id, mutate)
            if self.on_finish is not None:
                try:
                    self.on_finish(self.store.get(REMEDIATIONS, rid) or body)
                except Exception as exc:
                    logger.info("loop finish hook failed id=%s error=%s", rid, type(exc).__name__)

    def start(self, chat_id: str, decision: dict[str, Any], principal: dict[str, Any]) -> dict[str, Any]:
        """A fix asked for in the chat ("fix it" after a failure)."""
        constraints = decision.get("constraints") or {}
        failure = constraints.get("failure") or {}
        machine, job = str(constraints.get("machine") or ""), str(constraints.get("job") or "")
        return self._begin(
            "FX",
            incident={**failure, "service": constraints.get("service", ""), **({"machine": machine} if machine else {}), **({"job": job, "system": "jenkins"} if job else {})} if machine or job else None,
            mode="fix",
            chat_id=chat_id,
            decision_id=decision.get("id", ""),
            principal=principal,
            failure=constraints.get("failure") or {},
            service=constraints.get("service", ""),
            question=constraints.get("question", ""),
            must_approve=bool(constraints.get("must_approve")),
            title=str(constraints.get("title") or "")[:160] or f"Fix: {(constraints.get('failure') or {}).get('message') or constraints.get('question') or 'the last failure'}"[:160],
        )

    def start_investigation(self, incident: dict[str, Any], title: str, trigger_id: str = "") -> dict[str, Any]:
        """A proactive investigation, opened by an alert or a failed build. Nobody asked, so any change waits for an admin."""
        return self._begin(
            "IN",
            mode="investigate",
            chat_id="",
            decision_id="",
            principal={"user_id": "agent", "role": "system"},
            failure=incident if incident.get("tool") else {},
            incident=incident,
            service=str(incident.get("service") or ""),
            question=str(incident.get("summary") or title),
            title=title[:160],
            trigger_id=trigger_id,
        )

    def start_watch(self, watch_req: dict[str, Any], principal: dict[str, Any]) -> dict[str, Any]:
        """Watch a deploy the console just finished; roll back when errors rise (pre-approved or after approval)."""
        pre = ""
        if watch_req.get("rollback_preapproved") and principal.get("role") == "admin":
            pre = str(principal.get("user_id") or "admin")
        rollback = [
            {"tool": str(s.get("tool") or ""), "job": str(s.get("job") or ""), "args": {k: str(v) for k, v in (s.get("args") or {}).items()}, "why": str(s.get("why") or "")}
            for s in (watch_req.get("rollback") or [])[:4]
            if s.get("tool") in {"jenkins.build", "jenkins.set_tag"}
        ]
        watch_info: dict[str, Any] = {"service": str(watch_req.get("service") or ""), "run_id": str(watch_req.get("run_id") or ""), "digest": str(watch_req.get("digest") or "")}
        if watch_req.get("baseline") is not None:
            watch_info["baseline"] = int(watch_req["baseline"])
        return self._begin(
            "WA",
            mode="watch",
            chat_id=str(watch_req.get("chat_id") or ""),
            decision_id=str(watch_req.get("decision_id") or ""),
            principal=principal,
            failure={},
            incident={"kind": "deploy", "service": watch_info["service"]},
            service=watch_info["service"],
            question=f"Watch the deploy of {watch_info['service']}",
            title=f"Watching the deploy of {watch_info['service']}",
            watch=watch_info,
            rollback=rollback,
            rollback_preapproved_by=pre if rollback else "",
        )

    def _begin(self, prefix: str, mode: str, chat_id: str, decision_id: str, principal: dict[str, Any], failure: dict[str, Any], service: str, question: str, title: str, incident: Optional[dict[str, Any]] = None, trigger_id: str = "", watch: Optional[dict[str, Any]] = None, rollback: Optional[list[dict[str, Any]]] = None, rollback_preapproved_by: str = "", must_approve: bool = False) -> dict[str, Any]:
        rid = self.store.next_id(prefix)
        doc = self.store.put(
            REMEDIATIONS,
            rid,
            {
                "mode": mode,
                "title": title,
                "chat_id": chat_id,
                "decision_id": decision_id,
                "trigger_id": trigger_id,
                "requested_by": principal.get("user_id", ""),
                "requester_role": principal.get("role", "member"),
                "failure": failure,
                "incident": incident or failure,
                "service": service,
                "question": question,
                "status": "running",
                "round": 0,
                "commands": 0,
                "rounds": [],
                "watch": watch or {},
                "rollback": rollback or [],
                "rollback_preapproved_by": rollback_preapproved_by,
                "started_at": now_iso(),
            },
        )
        state = {
            "remediation_id": rid,
            "chat_id": chat_id,
            "mode": mode,
            "title": title,
            "failure": failure,
            "incident": incident or failure,
            "question": question,
            "service": service,
            "requester_role": principal.get("role", "member"),
            "requested_by": principal.get("user_id", ""),
            "round": 0,
            "commands": 0,
            "started": time.time(),
            "rounds": [],
            "status": "running",
            "watch": watch or {},
            "rollback": rollback or [],
            "rollback_preapproved_by": rollback_preapproved_by,
            "must_approve": must_approve,
        }
        self._run(rid, state)
        return self.store.get(REMEDIATIONS, rid) or doc

    def _run(self, rid: str, payload: Any) -> None:
        config = {"configurable": {"thread_id": rid}, "recursion_limit": 400}

        def go() -> None:
            try:
                self.graph.invoke(payload, config)
            except Exception as exc:
                logger.info("fix graph failed id=%s error=%s", rid, type(exc).__name__)
                current = self.store.get(REMEDIATIONS, rid) or {}
                self.store.put(REMEDIATIONS, rid, {**{k: v for k, v in current.items() if k not in {"_id", "version"}}, "status": "stopped", "stop_reason": f"The fix loop failed: {type(exc).__name__}: {exc}"[:400]})

        if self.background:
            threading.Thread(target=go, name=f"fix-{rid}", daemon=True).start()
        else:
            go()

    def answer(self, rid: str, approved: bool, by: dict[str, Any]) -> dict[str, Any]:
        if by.get("role") != "admin":
            raise RemediationError(403, "Only an admin can approve fix steps.")
        doc = self.store.get(REMEDIATIONS, rid)
        if not doc:
            raise RemediationError(404, "Unknown remediation.")
        if doc.get("status") == "needs_review":
            raise RemediationError(409, "This change is below the review threshold: review it first, then an admin approves it.")
        if not self.store.claim(REMEDIATIONS, rid, {"status": "awaiting_approval"}, {"status": "running" if approved else "stopping", "approved_by": by.get("user_id", "")}):
            raise RemediationError(409, f"The fix is {doc.get('status')}, not waiting for approval.")
        self._run(rid, Command(resume={"approved": approved, "by": by.get("user_id", "")}))
        return self.store.get(REMEDIATIONS, rid) or doc

    def review(self, rid: str, action: str, by: dict[str, Any], note: str = "") -> dict[str, Any]:
        """A change below the review threshold: the person who asked (or an admin) confirms it, or sends it back."""
        doc = self.store.get(REMEDIATIONS, rid)
        if not doc:
            raise RemediationError(404, "Unknown remediation.")
        if by.get("role") != "admin" and by.get("user_id") != doc.get("requested_by"):
            raise RemediationError(403, "Only the person who asked, or an admin, can review this change.")
        if action not in {"confirm", "change"}:
            raise RemediationError(400, "action must be confirm or change")
        if not self.store.claim(REMEDIATIONS, rid, {"status": "needs_review"}, {"status": "running", "reviewed_by": by.get("user_id", ""), "reviewed_at": now_iso(), "review_note": note[:500]}):
            raise RemediationError(409, f"The change is {doc.get('status')}, not waiting for a review.")
        self._run(rid, Command(resume={"action": action, "by": by.get("user_id", ""), "note": note[:500]}))
        return self.store.get(REMEDIATIONS, rid) or doc

    def abort(self, rid: str, by: dict[str, Any]) -> dict[str, Any]:
        """Stop a loop: no further step runs and every unused grant stops working. A step already running finishes."""
        doc = self.store.get(REMEDIATIONS, rid)
        if not doc:
            raise RemediationError(404, "Unknown remediation.")
        if by.get("role") != "admin" and by.get("user_id") != doc.get("requested_by"):
            raise RemediationError(403, "Only the person who asked, or an admin, can stop this.")
        if doc.get("status") in TERMINAL:
            return doc
        revoked = grant_store.revoke_loop(self.store, rid)
        body = {k: v for k, v in doc.items() if k not in {"_id", "version", "created_at", "updated_at"}}
        body.update({"status": "aborted", "abort": True, "aborted_by": by.get("user_id", ""), "aborted_at": now_iso(), "stop_reason": f"Stopped by {by.get('user_id') or 'a person'}; {revoked} unused approval(s) withdrawn.", "pending_steps": []})
        return self.store.put(REMEDIATIONS, rid, body)

    def working(self) -> dict[str, str]:
        """Loops that were at work, with their last update. One that waits for a person is not among them: its answer continues it."""
        return {row["id"]: str(row.get("updated_at") or "") for status in _WORKING for row in self.store.find(REMEDIATIONS, {"status": status})}

    def close_interrupted(self, before: dict[str, str]) -> list[str]:
        """Close the loops in `before` that have not moved since: the process that ran them is gone, and they would show as running forever."""
        closed = []
        for rid, updated_at in before.items():
            doc = self.store.get(REMEDIATIONS, rid) or {}
            if doc.get("status") not in _WORKING or str(doc.get("updated_at") or "") != updated_at:
                continue
            reason = "The agent restarted while it was working on this. If a change was running, check its result, then ask again."
            if self.store.claim(REMEDIATIONS, rid, {"status": doc["status"], "updated_at": doc.get("updated_at")}, {"status": "stopped", "interrupted": True, "stop_reason": reason, "finished_at": now_iso(), "pending_steps": []}):
                grant_store.revoke_loop(self.store, rid)
                closed.append(rid)
                if self.on_finish is not None:
                    try:
                        self.on_finish(self.store.get(REMEDIATIONS, rid) or doc)
                    except Exception as exc:
                        logger.info("loop finish hook failed id=%s error=%s", rid, type(exc).__name__)
        return closed

    def list(self, mode: str = "", limit: int = 50) -> list[dict[str, Any]]:
        filt = {"mode": mode} if mode else {}
        return self.store.find(REMEDIATIONS, filt, sort_key="started_at", descending=True, limit=limit)

    def get(self, rid: str) -> Optional[dict[str, Any]]:
        return self.store.get(REMEDIATIONS, rid)


_remediations: Optional[Remediations] = None


def get_remediations() -> Remediations:
    global _remediations
    if _remediations is None:
        _remediations = Remediations()
    return _remediations


def set_remediations(value: Optional[Remediations]) -> None:
    global _remediations
    _remediations = value


def close_interrupted_later(wait: float = _INTERRUPTED_AFTER_SECONDS) -> threading.Thread:
    """At start: note the loops an earlier process left at work, and close those that are still where they were after `wait` seconds."""

    def run() -> None:
        try:
            before = get_remediations().working()
            if not before:
                return
            time.sleep(wait)
            closed = get_remediations().close_interrupted(before)
            if closed:
                logger.info("loops closed after a restart: %s", ", ".join(closed))
        except Exception as exc:
            logger.info("interrupted loops were not checked error=%s", type(exc).__name__)

    thread = threading.Thread(target=run, name="interrupted-loops", daemon=True)
    thread.start()
    return thread


def _with_local_reads(execute: Executor) -> Executor:
    """AWS reads run in this process with the read-only credentials; everything else goes to the console."""

    def run(step: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        if step.get("tool") == "aws.call" and step.get("tier", "T0") == "T0":
            import json as _json

            from app.connectors import aws

            args = step.get("args") or {}
            try:
                params = _json.loads(args.get("params") or "{}") if isinstance(args.get("params"), str) else (args.get("params") or {})
            except ValueError:
                return {"ok": False, "summary": "", "error": {"class": "input", "message": "params is not JSON"}}
            level, why = aws.tier(str(args.get("service") or ""), str(args.get("operation") or ""), params)
            if level != "T0":
                return {"ok": False, "summary": "", "error": {"class": "refused", "message": f"Not a read: {why}"}}
            out = aws.call(str(args.get("service") or ""), str(args.get("operation") or ""), params, region=str(args.get("region") or ""), read_only=True)
            return out if out.get("ok") else {**out, "error": {"class": "aws", "message": str(out.get("summary") or "")[:300]}}
        return execute(step, context)

    return run
