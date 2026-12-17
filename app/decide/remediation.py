"""Starts, resumes and reports fix-graph runs. Each run is a remediation document the chat can poll."""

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
from app.graphs.fix import build_fix_graph
from app.graphs.tools import ConsoleExecutor, Executor

logger = logging.getLogger(__name__)

REMEDIATIONS = "remediations"


class RemediationError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class Remediations:
    def __init__(self, store: Optional[DocStore] = None, executor: Optional[Executor] = None, model: Any = "auto", saver: Any = None, background: bool = True) -> None:
        self._store = store
        self.executor = executor or ConsoleExecutor()
        self._model = make_chat_model() if model == "auto" else model
        self.background = background
        self.graph = build_fix_graph(self.executor, self._model, self._record, saver if saver is not None else checkpointer())

    @property
    def store(self) -> DocStore:
        return self._store or default_store()

    def _record(self, state: dict[str, Any]) -> None:
        rid = state.get("remediation_id")
        if not rid:
            return
        current = self.store.get(REMEDIATIONS, rid) or {}
        body = {k: v for k, v in current.items() if k not in {"_id", "version", "created_at", "updated_at"}}
        body.update(
            {
                "status": state.get("status") or body.get("status") or "running",
                "round": state.get("round", 0),
                "commands": state.get("commands", 0),
                "rounds": state.get("rounds") or [],
                "stop_reason": state.get("stop_reason", ""),
                "pending_steps": state.get("planned") if state.get("status") == "awaiting_approval" else [],
            }
        )
        self.store.put(REMEDIATIONS, rid, body)
        if body["status"] in {"fixed", "stopped"}:
            chat_id = body.get("chat_id")
            if chat_id:
                def mutate(ctx: dict[str, Any]) -> None:
                    if body["status"] == "fixed":
                        ctx["last_failure"] = None
                ChatContextStore(self.store).update(chat_id, mutate)

    def start(self, chat_id: str, decision: dict[str, Any], principal: dict[str, Any]) -> dict[str, Any]:
        constraints = decision.get("constraints") or {}
        rid = self.store.next_id("FX")
        doc = self.store.put(
            REMEDIATIONS,
            rid,
            {
                "chat_id": chat_id,
                "decision_id": decision.get("id", ""),
                "requested_by": principal.get("user_id", ""),
                "requester_role": principal.get("role", "member"),
                "failure": constraints.get("failure") or {},
                "service": constraints.get("service", ""),
                "question": constraints.get("question", ""),
                "status": "running",
                "round": 0,
                "commands": 0,
                "rounds": [],
                "started_at": now_iso(),
            },
        )
        state = {
            "remediation_id": rid,
            "chat_id": chat_id,
            "failure": doc["failure"],
            "question": doc["question"],
            "service": doc["service"],
            "requester_role": doc["requester_role"],
            "round": 0,
            "commands": 0,
            "started": time.time(),
            "rounds": [],
            "status": "running",
        }
        self._run(rid, state)
        return self.store.get(REMEDIATIONS, rid) or doc

    def _run(self, rid: str, payload: Any) -> None:
        config = {"configurable": {"thread_id": rid}, "recursion_limit": 200}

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
        if not self.store.claim(REMEDIATIONS, rid, {"status": "awaiting_approval"}, {"status": "running" if approved else "stopping", "approved_by": by.get("user_id", "")}):
            raise RemediationError(409, f"The fix is {doc.get('status')}, not waiting for approval.")
        self._run(rid, Command(resume={"approved": approved, "by": by.get("user_id", "")}))
        return self.store.get(REMEDIATIONS, rid) or doc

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
