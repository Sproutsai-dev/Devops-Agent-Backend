"""Run gates: the backend decides whether each step of a run may execute.

The console executes steps, but before every write it asks authorize(). A step runs only when:
  * the run was registered from a decision at confidence 100 with the same plan hash,
  * the step is the registered step at that position (same tool, job and target),
  * writes are not paused by the kill switch,
  * every write was approved by an admin (an admin's own writes too, unless DECIDE_ADMIN_WRITES_NEED_APPROVAL=off).
If this service cannot be reached, the console must not run the write (fail closed).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from app.decide.planner import WRITE_TOOLS, plan_hash
from app.decide.store import DocStore, default_store, now_iso

GATES = "run_gates"
TOKENS = "approval_tokens_v2"
SYSTEM = "counters"
SYSTEM_ID = "system_state"
TOKEN_TTL = timedelta(hours=24)

# Arguments that identify the target. Other arguments (question text, progress) may differ.
TARGET_ARGS = (
    "service", "machine", "targets", "action", "tag", "TAG", "group", "container", "datasource_uid", "command", "host",
    "path", "domain", "conf_path", "upstream", "name", "zone", "type", "value", "operation", "schedule", "user", "template", "repo_url", "digest", "before", "after",
)


def admin_writes_need_approval() -> bool:
    """Every write waits for an admin's approval, also when an admin asked for it (DECIDE_ADMIN_WRITES_NEED_APPROVAL=off restores self-run)."""
    return os.environ.get("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "on").lower() not in {"off", "false", "0", "no"}


class GateError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _store(store: Optional[DocStore]) -> DocStore:
    return store or default_store()


# System state -----------------------------------------------------------------------------------


def system_state(store: Optional[DocStore] = None) -> dict[str, Any]:
    row = _store(store).get(SYSTEM, SYSTEM_ID) or {}
    return {"kill_switch": bool(row.get("kill_switch")), "live_writes": bool(row.get("live_writes", True)), "updated_by": row.get("updated_by", "")}


def set_system_state(changes: dict[str, Any], by: str, store: Optional[DocStore] = None) -> dict[str, Any]:
    st = _store(store)
    current = st.get(SYSTEM, SYSTEM_ID) or {}
    body = {k: v for k, v in current.items() if k not in {"_id", "version", "created_at", "updated_at"}}
    for key in ("kill_switch", "live_writes"):
        if key in changes and changes[key] is not None:
            body[key] = bool(changes[key])
    body["updated_by"] = by
    st.put(SYSTEM, SYSTEM_ID, body)
    return system_state(st)


# Gates ----------------------------------------------------------------------------------------


def _is_write(step: dict[str, Any]) -> bool:
    return step.get("tool") in WRITE_TOOLS or step.get("tier", "T0") != "T0"


def _target(step: dict[str, Any]) -> dict[str, Any]:
    args = step.get("args") or {}
    return {"tool": step.get("tool"), "job": step.get("job") or "", **{k: str(args[k]) for k in TARGET_ARGS if args.get(k) not in (None, "")}}


def register(run_id: str, decision: dict[str, Any], principal: dict[str, Any], store: Optional[DocStore] = None) -> dict[str, Any]:
    st = _store(store)
    existing = st.get(GATES, run_id)
    if existing:
        if existing.get("decision_id") != decision.get("id"):
            raise GateError(409, "This run is registered to another decision.")
        return existing
    if decision.get("status") != "planned":
        raise GateError(409, "The decision has no settled plan to run.")
    steps = decision.get("steps") or []
    if plan_hash(steps) != decision.get("plan_hash"):
        raise GateError(409, "The plan changed after it was decided.")
    from app.decide.ops import has_writes, review_threshold, undo_of

    if decision.get("kind") == "plan" and has_writes(steps) and int(decision.get("confidence") or 0) < review_threshold() and not decision.get("reviewed_by"):
        raise GateError(409, f"The plan is below {review_threshold()}% confidence and has not been reviewed.")
    writes = [s for s in steps if _is_write(s)]
    role = decision.get("requester_role") or principal.get("role", "member")
    state = "approved" if (not writes or (role == "admin" and not admin_writes_need_approval() and not (decision.get("constraints") or {}).get("must_approve"))) else "awaiting_approval"
    st.claim("decisions", decision["id"], {"status": "planned"}, {"status": "running", "run_id": run_id})
    return st.put(
        GATES,
        run_id,
        {
            "run_id": run_id,
            "decision_id": decision["id"],
            "chat_id": decision.get("chat_id", ""),
            "plan_hash": decision.get("plan_hash"),
            "steps": [_target(s) | {"id": s.get("id"), "write": _is_write(s), "undo": undo_of(s), "rev": str((s.get("args") or {}).get("_rev") or "")} for s in steps],
            "reviewed_by": decision.get("reviewed_by", ""),
            "requested_by": decision.get("requested_by", ""),
            "requester_role": role,
            "state": state,
            "approved_by": principal.get("user_id", "") if state == "approved" and writes else "",
            "authorized": [],
        },
    )


FOLLOWUP_READS = frozenset(
    {"logs.search", "prom.query", "grafana.query", "obs.service_health", "jenkins.query", "vm.status", "vm.inspect", "vm.ssh", "azure.health", "azure.cost_review", "cost.query"}
)
MAX_FOLLOWUP_ROUNDS = 3
MAX_RUN_STEPS = 20


def extend(run_id: str, decision: dict[str, Any], steps: list[dict[str, Any]], store: Optional[DocStore] = None) -> dict[str, Any]:
    """Add read-only follow-up steps to a running plan: the observe-and-read-more loop.

    Only reads are accepted, each is checked like a delegated step, and the plan hash is renewed on both
    the decision and the gate, so authorize() keeps refusing anything that was not checked here."""
    from app.decide.planner import TOOLS_BY_INTENT, validate_steps

    st = _store(store)
    gate = st.get(GATES, run_id)
    if not gate or gate.get("decision_id") != decision.get("id"):
        raise GateError(404, "This run was not registered from that decision.")
    if gate.get("state") not in {"approved", "running"}:
        raise GateError(409, f"The run is {gate.get('state')}; no more steps can be added.")
    rounds = int(gate.get("followup_rounds") or 0)
    if rounds >= MAX_FOLLOWUP_ROUNDS:
        raise GateError(409, f"This run already had {MAX_FOLLOWUP_ROUNDS} follow-up rounds.")
    current = list(decision.get("steps") or [])
    if not steps:
        return {"ok": True, "rejected": [], "plan_hash": decision.get("plan_hash"), "steps": current, "added": []}
    room = MAX_RUN_STEPS - len(current)
    if room <= 0:
        raise GateError(409, f"The run already has {MAX_RUN_STEPS} steps.")
    added: list[dict[str, Any]] = []
    for offset, step in enumerate(steps[: min(4, room)], start=1):
        tool = str(step.get("tool") or "")
        added.append({"id": len(current) + offset, "tool": tool, "tier": "T0", "job": str(step.get("job") or ""), "args": {k: str(v) for k, v in (step.get("args") or {}).items()}, "confidence": 100, "followup": rounds + 1})
    intent = decision.get("intent", "other")
    constraints = dict(decision.get("constraints") or {})
    constraints["allowed_tools"] = sorted((set(constraints.get("allowed_tools") or TOOLS_BY_INTENT.get(intent, frozenset())) | FOLLOWUP_READS) - WRITE_TOOLS)
    constraints["writes"] = False
    rejected = validate_steps(intent, constraints, added)
    flagged = {r["step"] for r in rejected}
    for index, step in enumerate(added, start=1):
        if step.get("tier", "T0") != "T0" and str(index) not in flagged:
            rejected.append({"step": str(index), "tool": step["tool"], "reason": "a follow-up step may only read"})
    if rejected:
        return {"ok": False, "rejected": rejected, "plan_hash": decision.get("plan_hash"), "steps": current, "added": []}
    combined = current + added
    digest = plan_hash(combined)
    if not st.claim(GATES, run_id, {"plan_hash": gate.get("plan_hash")}, {
        "plan_hash": digest,
        "steps": list(gate.get("steps") or []) + [_target(s) | {"id": s["id"], "write": False} for s in added],
        "followup_rounds": rounds + 1,
    }):
        raise GateError(409, "The run changed while the follow-up was being added. Try again.")
    st.claim("decisions", decision["id"], {"plan_hash": decision.get("plan_hash")}, {"steps": combined, "plan_hash": digest})
    return {"ok": True, "rejected": [], "plan_hash": digest, "steps": combined, "added": added}


def get_gate(run_id: str, store: Optional[DocStore] = None) -> Optional[dict[str, Any]]:
    return _store(store).get(GATES, run_id)


def authorize(run_id: str, step_id: int, step: dict[str, Any], plan: str, store: Optional[DocStore] = None) -> dict[str, Any]:
    st = _store(store)
    gate = st.get(GATES, run_id)
    if not gate:
        return {"ok": False, "reason": "This run was not registered from a decision, so its steps may not run."}
    if plan != gate.get("plan_hash"):
        return {"ok": False, "reason": "The plan hash does not match the decided plan."}
    registered = next((s for s in gate.get("steps") or [] if int(s.get("id") or 0) == int(step_id)), None)
    if registered is None:
        return {"ok": False, "reason": f"Step {step_id} is not in the decided plan."}
    asked = _target(step)
    for key, value in asked.items():
        if key in registered and str(registered[key]) != str(value):
            return {"ok": False, "reason": f"Step {step_id} {key} is {value}, but the decided plan says {registered[key]}."}
    if registered.get("write"):
        system = system_state(st)
        if system["kill_switch"]:
            return {"ok": False, "reason": "Writes are paused by the kill switch."}
        if gate.get("state") != "approved":
            return {"ok": False, "reason": "An admin has not approved this run yet." if gate.get("state") == "awaiting_approval" else f"The run is {gate.get('state')}."}
    # A full production release has two steps per pipeline; a rollback and an undo look every one of them up here.
    log = list(gate.get("authorized") or []) + [{"step": int(step_id), "at": now_iso()}]
    st.claim(GATES, run_id, {"plan_hash": gate.get("plan_hash")}, {"authorized": log[-400:]})
    return {"ok": True, "reason": "", "write": bool(registered.get("write")), "live_writes": system_state(st)["live_writes"]}


_MOVING_TAGS = {"gold", "latest", "stable", "prod", "production", "current", "main", "master", "dev", "develop", "staging", "test"}
_DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
MAX_ROLLBACKS_PER_JOB = 2


def release_rollback_on() -> bool:
    return os.environ.get("RELEASE_AUTO_ROLLBACK", "on").lower() not in {"off", "false", "0", "no"}


def authorize_rollback(run_id: str, request: dict[str, Any], by: dict[str, Any], store: Optional[DocStore] = None) -> dict[str, Any]:
    """May the release monitor put one service back on an earlier version, without asking again?

    The approval of a release covers this, and nothing more: the run must be an approved release that is still open, the
    job must be one this run deployed, and the version must be a fixed tag whose digest is not the failing image. That
    version may be the present GOLD image: a stable GOLD is a good way back. When GOLD is what fails, its digest is the
    failing one, so it is refused. The kill switch and RELEASE_AUTO_ROLLBACK=off stop it. Every yes is recorded on the gate."""
    from app.decide.jenkins import never_touch

    def no(reason: str) -> dict[str, Any]:
        return {"ok": False, "reason": reason}

    st = _store(store)
    gate = st.get(GATES, run_id)
    if not gate:
        return no("This run was not registered from a decision.")
    if by.get("role") != "admin" and by.get("user_id") not in {gate.get("requested_by"), gate.get("approved_by")}:
        return no("Only the people behind this release can roll it back.")
    if not release_rollback_on():
        return no("Automatic rollback is turned off (RELEASE_AUTO_ROLLBACK).")
    if system_state(st)["kill_switch"]:
        return no("Writes are paused by the kill switch.")
    if gate.get("state") != "approved" or not gate.get("approved_by"):
        return no(f"The run is {gate.get('state')}, not an approved release.")
    job = str(request.get("job") or "")
    started = {int(a.get("step") or 0) for a in gate.get("authorized") or []}
    deployed = [s for s in gate.get("steps") or [] if s.get("tool") == "jenkins.build" and s.get("write") and s.get("job") == job and int(s.get("id") or 0) in started]
    if not job or not deployed:
        return no(f"{job or 'That job'} was not deployed by this run.")
    if "prod" not in job.lower() or never_touch(job):
        return no(f"{job} is not a production deploy job this agent may change.")
    if not any(s.get("tool") == "obs.verify_release" for s in gate.get("steps") or []):
        return no("This run is not a release.")
    tag, digest = str(request.get("tag") or ""), str(request.get("digest") or "")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}", tag) or tag.lower() in _MOVING_TAGS:
        return no(f"{tag or 'An empty tag'} is not a fixed version tag.")
    if not _DIGEST.match(digest):
        return no("The version to go back to has no digest.")
    if request.get("adds_tag") and tag != f"rollback-{digest[7:19]}":
        return no("A tag added for a rollback must be named after its image.")
    if digest == str(request.get("failing_digest") or ""):
        return no("That version is the one that is failing.")
    done = list(gate.get("rollbacks") or [])
    if sum(1 for row in done if row.get("job") == job) >= MAX_ROLLBACKS_PER_JOB:
        return no(f"{job} was already rolled back in this run.")
    row = {"job": job, "tag": tag, "digest": digest, "reason": str(request.get("reason") or "")[:400], "adds_tag": bool(request.get("adds_tag")), "is_gold": digest == str(request.get("gold_digest") or ""), "approved_by": gate.get("approved_by"), "at": now_iso()}
    if not st.claim(GATES, run_id, {"state": "approved"}, {"rollbacks": done + [row]}):
        return no("The run was closed or aborted.")
    return {"ok": True, "reason": "", "live_writes": system_state(st)["live_writes"]}


def decide_gate(run_id: str, action: str, by: dict[str, Any], store: Optional[DocStore] = None) -> dict[str, Any]:
    """approve or reject a waiting run. Only an admin; the first answer wins."""
    st = _store(store)
    if by.get("role") != "admin":
        raise GateError(403, "Only an admin can approve or reject.")
    if action not in {"approve", "reject"}:
        raise GateError(400, "action must be approve or reject")
    gate = st.get(GATES, run_id)
    if not gate:
        raise GateError(404, "Unknown run.")
    new_state = "approved" if action == "approve" else "rejected"
    if not st.claim(GATES, run_id, {"state": "awaiting_approval"}, {"state": new_state, "approved_by" if action == "approve" else "rejected_by": by.get("user_id", ""), "decided_at": now_iso()}):
        current = (st.get(GATES, run_id) or {}).get("state")
        raise GateError(409, f"The run is already {current}.")
    if action == "reject" and gate.get("decision_id"):
        from app.agentic import chat_learning

        chat_learning.add_signal(st, str(gate["decision_id"]), "approval_rejected", by=by.get("user_id", ""), source="approval")
    return st.get(GATES, run_id) or {}


ABORTABLE = {"awaiting_approval", "approved", "running", "awaiting_input", "paused"}


def abort_gate(run_id: str, by: dict[str, Any], store: Optional[DocStore] = None) -> dict[str, Any]:
    """Stop a run: no further step is authorized; only the undo steps approved with the plan may run. Idempotent."""
    st = _store(store)
    gate = st.get(GATES, run_id)
    if not gate:
        raise GateError(404, "Unknown run.")
    if by.get("role") != "admin" and by.get("user_id") != gate.get("requested_by"):
        raise GateError(403, "Only the person who asked, or an admin, can abort this run.")
    state = gate.get("state")
    if state in {"aborting", "aborted", "abort_failed"}:
        return gate
    if state not in ABORTABLE:
        raise GateError(409, f"The run is already {state}.")
    audit = list(gate.get("abort_log") or []) + [{"by": by.get("user_id", ""), "at": now_iso(), "from": state}]
    if not st.claim(GATES, run_id, {"state": state}, {"state": "aborting", "aborted_by": by.get("user_id", ""), "abort_requested_at": now_iso(), "abort_from": state, "abort_log": audit[-20:]}):
        return abort_gate(run_id, by, st)
    return st.get(GATES, run_id) or {}


def authorize_undo(run_id: str, step_id: int, undo: dict[str, Any], store: Optional[DocStore] = None) -> dict[str, Any]:
    """An undo may run only while the run is aborting, only for a step that ran, and only as approved with the plan."""
    st = _store(store)
    gate = st.get(GATES, run_id)
    if not gate:
        return {"ok": False, "reason": "Unknown run."}
    if gate.get("state") not in {"aborting", "abort_failed"}:
        return {"ok": False, "reason": f"The run is {gate.get('state')}; undo steps run only during an abort."}
    registered = next((s for s in gate.get("steps") or [] if int(s.get("id") or 0) == int(step_id)), None)
    if registered is None:
        return {"ok": False, "reason": f"Step {step_id} is not in the decided plan."}
    if not registered.get("undo"):
        return {"ok": False, "reason": f"Step {step_id} has no approved undo."}
    if json.dumps(registered["undo"], sort_keys=True) != json.dumps(undo or {}, sort_keys=True):
        return {"ok": False, "reason": f"The undo for step {step_id} is not the one approved with the plan."}
    if not any(int(a.get("step") or 0) == int(step_id) for a in gate.get("authorized") or []):
        return {"ok": False, "reason": f"Step {step_id} never ran, so there is nothing to undo."}
    log = list(gate.get("undone") or []) + [{"step": int(step_id), "at": now_iso()}]
    st.claim(GATES, run_id, {"run_id": run_id}, {"undone": log[-50:]})
    return {"ok": True, "reason": "", "live_writes": system_state(st)["live_writes"], "registered": registered}


def record_output(run_id: str, step_id: int, output: dict[str, Any], store: Optional[DocStore] = None) -> None:
    """What an approved call returned (new ids, the record as it was before), for its undo."""
    st = _store(store)
    gate = st.get(GATES, run_id)
    if not gate:
        return
    outputs = dict(gate.get("outputs") or {})
    outputs[str(step_id)] = output
    st.claim(GATES, run_id, {"run_id": run_id}, {"outputs": outputs})


def close_gate(run_id: str, state: str, store: Optional[DocStore] = None) -> None:
    st = _store(store)
    gate = st.get(GATES, run_id)
    if gate:
        st.claim(GATES, run_id, {"run_id": run_id}, {"state": state, "closed_at": now_iso()})
        st.claim("decisions", gate["decision_id"], {"status": "running"}, {"status": state})
        # How the run ended is a signal on the question that planned it (learning from past chats).
        signal = {"succeeded": "run_succeeded", "failed": "run_failed", "aborted": "run_aborted", "abort_failed": "run_aborted"}.get(state)
        if signal and gate.get("decision_id"):
            from app.agentic import chat_learning

            chat_learning.add_signal(st, str(gate["decision_id"]), signal, by=str(gate.get("requested_by") or ""), source="run")


# Approval tokens (v2) ---------------------------------------------------------------------------------


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_token(run_id: str, action: str, admin: dict[str, Any], store: Optional[DocStore] = None) -> str:
    """A one-time link token. Only its sha256 is stored."""
    raw = secrets.token_urlsafe(32)
    _store(store).put(
        TOKENS,
        _digest(raw),
        {
            "run_id": run_id,
            "action": action,
            "admin_id": admin.get("user_id", ""),
            "admin_email": admin.get("email", ""),
            "expires_at": (datetime.now(timezone.utc) + TOKEN_TTL).isoformat(),
            "used": False,
        },
    )
    return raw


def peek_token(raw: str, store: Optional[DocStore] = None) -> dict[str, Any]:
    """What a link would do, for the confirmation page. Does not use the token."""
    row = _store(store).get(TOKENS, _digest(raw or ""))
    if not row:
        return {"ok": False, "reason": "This link is not valid."}
    if row.get("used"):
        return {"ok": False, "reason": "This link was already used.", "run_id": row["run_id"], "action": row["action"]}
    if row.get("expires_at", "") < datetime.now(timezone.utc).isoformat():
        return {"ok": False, "reason": "This link has expired.", "run_id": row["run_id"], "action": row["action"]}
    return {"ok": True, "run_id": row["run_id"], "action": row["action"]}


def consume_token(raw: str, store: Optional[DocStore] = None) -> dict[str, Any]:
    """POST only. Marks the token used, then approves or rejects as the admin it was issued to."""
    st = _store(store)
    digest = _digest(raw or "")
    seen = peek_token(raw, st)
    if not seen["ok"]:
        raise GateError(410, seen["reason"])
    if not st.claim(TOKENS, digest, {"used": False}, {"used": True, "used_at": now_iso()}):
        raise GateError(410, "This link was already used.")
    row = st.get(TOKENS, digest) or {}
    gate = decide_gate(row["run_id"], row["action"], {"role": "admin", "user_id": row.get("admin_id") or row.get("admin_email", "")}, st)
    # Sibling links for the same run stop working once one is used.
    for other in st.find(TOKENS, {"run_id": row["run_id"], "used": False}):
        st.claim(TOKENS, other["id"], {"used": False}, {"used": True, "used_at": now_iso(), "superseded": True})
    return gate


def approval_mail(
    run_id: str,
    admins: list[dict[str, Any]],
    origin: str,
    summary: dict[str, Any],
    store: Optional[DocStore] = None,
) -> list[str]:
    """One mail per admin, each with its own approve and reject links, through the outbox."""
    from app.notify.outbox import get_outbox, render

    st = _store(store)
    gate = st.get(GATES, run_id)
    if not gate:
        raise GateError(404, "Unknown run.")
    decision = st.get("decisions", gate["decision_id"]) or {}
    steps = [
        {"id": s.get("id"), "tool": s.get("tool"), "target": s.get("job") or s.get("machine") or s.get("service") or "", "tier": "write" if s.get("write") else "read"}
        for s in gate.get("steps") or []
    ]
    queued: list[str] = []
    base = origin.rstrip("/")
    for admin in admins:
        email = str(admin.get("email") or "").strip()
        if not email:
            continue
        approve = issue_token(run_id, "approve", admin, st)
        reject = issue_token(run_id, "reject", admin, st)
        values = {
            "title": summary.get("title") or f"run {run_id}",
            "requester": summary.get("requester") or gate.get("requested_by", "A member"),
            "question": summary.get("question") or decision.get("question", ""),
            "steps": steps,
            "confidence": decision.get("confidence", 100),
            "why": summary.get("why", ""),
            "approve_url": f"{base}/approvals/{approve}",
            "reject_url": f"{base}/approvals/{reject}",
        }
        mail = get_outbox().enqueue(
            email,
            f"Approval needed: {values['title']}",
            render("approval.txt.j2", **values),
            render("approval.html.j2", **values),
            kind="approval",
            ref=run_id,
        )
        queued.append(mail["id"])
    return queued
