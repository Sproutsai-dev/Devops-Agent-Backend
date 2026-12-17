"""Decision, choice, run-gate, approval, outbox, system-state and remediation routes.

All routes are under {api_prefix}/internal and need the console's token (current_principal).
The console forwards the signed-in person's id and role in x-ops-user and x-ops-role.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from app.decide.context import ChatContextStore
from app.decide.gates import (
    GateError,
    extend,
    approval_mail,
    authorize,
    close_gate,
    consume_token,
    decide_gate,
    get_gate,
    peek_token,
    register,
    set_system_state,
    system_state,
)
from app.decide.remediation import RemediationError, get_remediations
from app.decide.service import DecisionError, get_service
from app.decide.store import VersionConflict, default_store
from app.notify.outbox import get_outbox
from app.policy.engine import Principal


class DecideIn(BaseModel):
    chat_id: str
    question: str = Field(max_length=20000)
    client_turn_id: str = ""


class ChooseIn(BaseModel):
    option_id: str


class StepsIn(BaseModel):
    steps: list[dict[str, Any]]


class ExtendIn(BaseModel):
    steps: list[dict[str, Any]]


class RegisterIn(BaseModel):
    run_id: str
    decision_id: str


class AuthorizeIn(BaseModel):
    step_id: int
    plan_hash: str
    step: dict[str, Any]


class GateActionIn(BaseModel):
    action: str


class CloseIn(BaseModel):
    state: str


class ApprovalMailIn(BaseModel):
    admins: list[dict[str, str]]
    origin: str
    title: str = ""
    requester: str = ""
    question: str = ""
    why: str = ""


class TokenIn(BaseModel):
    token: str


class ContextIn(BaseModel):
    context: dict[str, Any]


class TurnIn(BaseModel):
    role: str
    text: str = Field(max_length=20000)
    run_id: str = ""


class FailureIn(BaseModel):
    failure: Optional[dict[str, Any]] = None


class SystemIn(BaseModel):
    kill_switch: Optional[bool] = None
    live_writes: Optional[bool] = None


class FixAnswerIn(BaseModel):
    approved: bool


def _who(principal: Principal) -> dict[str, Any]:
    return {"user_id": principal.user_id, "role": principal.role, "email": principal.email, "name": principal.name}


def _fail(exc: Exception) -> HTTPException:
    status = getattr(exc, "status", 500)
    return HTTPException(status_code=status, detail=getattr(exc, "detail", str(exc)))


def build_router(prefix: str, current_principal: Callable[..., Principal]) -> APIRouter:
    router = APIRouter(prefix=f"{prefix}/internal")

    # Chat context ---------------------------------------------------------------

    @router.get("/chats/{chat_id}/context")
    def get_context(chat_id: str, principal: Principal = Depends(current_principal)):
        return ChatContextStore(default_store()).get(chat_id, principal.user_id)

    @router.put("/chats/{chat_id}/context")
    def put_context(chat_id: str, body: ContextIn, if_match: str = Header(default=""), principal: Principal = Depends(current_principal)):
        if not if_match.isdigit():
            raise HTTPException(428, "If-Match with the context version is required")
        context = {**body.context, "id": chat_id}
        try:
            return ChatContextStore(default_store()).save(context, expected_version=int(if_match))
        except VersionConflict as exc:
            raise HTTPException(412, str(exc))

    @router.post("/chats/{chat_id}/turns")
    def add_turn(chat_id: str, body: TurnIn, principal: Principal = Depends(current_principal)):
        return ChatContextStore(default_store()).update(chat_id, lambda ctx: ChatContextStore.add_turn(ctx, body.role, body.text, body.run_id), owner=principal.user_id)

    @router.put("/chats/{chat_id}/failure")
    def set_failure(chat_id: str, body: FailureIn, principal: Principal = Depends(current_principal)):
        return ChatContextStore(default_store()).update(chat_id, lambda ctx: ctx.__setitem__("last_failure", body.failure), owner=principal.user_id)

    # Decisions and choices --------------------------------------------------------

    @router.post("/decide")
    def decide(body: DecideIn, principal: Principal = Depends(current_principal)):
        try:
            decision = get_service().decide(body.chat_id, body.question, _who(principal), body.client_turn_id)
        except DecisionError as exc:
            raise _fail(exc)
        return _with_remediation(decision, principal)

    @router.get("/decisions/{decision_id}")
    def get_decision(decision_id: str, principal: Principal = Depends(current_principal)):
        found = get_service().get(decision_id)
        if not found:
            raise HTTPException(404, "unknown decision")
        return found

    @router.post("/decisions/{decision_id}/steps")
    def submit_steps(decision_id: str, body: StepsIn, principal: Principal = Depends(current_principal)):
        try:
            return get_service().submit_steps(decision_id, body.steps)
        except DecisionError as exc:
            raise _fail(exc)

    @router.post("/chats/{chat_id}/choices/{choice_id}")
    def choose(chat_id: str, choice_id: str, body: ChooseIn, principal: Principal = Depends(current_principal)):
        try:
            decision = get_service().choose(chat_id, choice_id, body.option_id, _who(principal))
        except DecisionError as exc:
            raise _fail(exc)
        return _with_remediation(decision, principal)

    @router.delete("/chats/{chat_id}/choices/{choice_id}")
    def cancel_choice(chat_id: str, choice_id: str, principal: Principal = Depends(current_principal)):
        try:
            return get_service().cancel_choice(chat_id, choice_id, _who(principal))
        except DecisionError as exc:
            raise _fail(exc)

    # Run gates ---------------------------------------------------------------------

    @router.post("/runs/register")
    def register_run(body: RegisterIn, principal: Principal = Depends(current_principal)):
        decision = get_service().get(body.decision_id)
        if not decision:
            raise HTTPException(404, "unknown decision")
        try:
            return register(body.run_id, decision, _who(principal))
        except GateError as exc:
            raise _fail(exc)

    @router.get("/runs/{run_id}/gate")
    def gate(run_id: str, principal: Principal = Depends(current_principal)):
        found = get_gate(run_id)
        if not found:
            raise HTTPException(404, "unknown run")
        return found

    @router.post("/runs/{run_id}/authorize")
    def authorize_step(run_id: str, body: AuthorizeIn, principal: Principal = Depends(current_principal)):
        return authorize(run_id, body.step_id, body.step, body.plan_hash)

    @router.post("/runs/{run_id}/extend")
    def extend_run(run_id: str, body: ExtendIn, principal: Principal = Depends(current_principal)):
        found = get_gate(run_id)
        decision = get_service().get(str((found or {}).get("decision_id") or ""))
        if not found or not decision:
            raise HTTPException(404, "unknown run")
        try:
            return extend(run_id, decision, body.steps)
        except GateError as exc:
            raise _fail(exc)

    @router.post("/runs/{run_id}/decision")
    def gate_action(run_id: str, body: GateActionIn, principal: Principal = Depends(current_principal)):
        try:
            return decide_gate(run_id, body.action, _who(principal))
        except GateError as exc:
            raise _fail(exc)

    @router.post("/runs/{run_id}/close")
    def close(run_id: str, body: CloseIn, principal: Principal = Depends(current_principal)):
        close_gate(run_id, body.state)
        return {"ok": True}

    @router.post("/runs/{run_id}/approval-mail")
    def send_approval_mail(run_id: str, body: ApprovalMailIn, principal: Principal = Depends(current_principal)):
        try:
            queued = approval_mail(run_id, body.admins, body.origin, body.model_dump())
        except GateError as exc:
            raise _fail(exc)
        get_outbox().deliver_pending()
        return {"queued": queued}

    @router.post("/approvals/peek")
    def approval_peek(body: TokenIn, principal: Principal = Depends(current_principal)):
        return peek_token(body.token)

    @router.post("/approvals/consume")
    def approval_consume(body: TokenIn, principal: Principal = Depends(current_principal)):
        try:
            return consume_token(body.token)
        except GateError as exc:
            raise _fail(exc)

    @router.get("/outbox")
    def outbox(state: str = "", principal: Principal = Depends(current_principal)):
        if principal.role != "admin":
            raise HTTPException(403)
        filt = {"state": state} if state else {}
        rows = default_store().find("mail_outbox", filt, sort_key="updated_at", descending=True, limit=100)
        return [{k: v for k, v in row.items() if k not in {"html", "text"}} for row in rows]

    @router.post("/outbox/deliver")
    def outbox_deliver(principal: Principal = Depends(current_principal)):
        return {"sent": get_outbox().deliver_pending()}

    # System state ------------------------------------------------------------------

    @router.get("/system")
    def get_system(principal: Principal = Depends(current_principal)):
        return system_state()

    @router.put("/system")
    def put_system(body: SystemIn, principal: Principal = Depends(current_principal)):
        if principal.role != "admin":
            raise HTTPException(403)
        return set_system_state(body.model_dump(), principal.user_id)

    # Remediations --------------------------------------------------------------------

    @router.get("/remediations/{rid}")
    def get_remediation(rid: str, principal: Principal = Depends(current_principal)):
        found = get_remediations().get(rid)
        if not found:
            raise HTTPException(404, "unknown remediation")
        return found

    @router.post("/remediations/{rid}/approval")
    def answer_remediation(rid: str, body: FixAnswerIn, principal: Principal = Depends(current_principal)):
        try:
            return get_remediations().answer(rid, body.approved, _who(principal))
        except RemediationError as exc:
            raise _fail(exc)

    return router


def _with_remediation(decision: dict[str, Any], principal: Principal) -> dict[str, Any]:
    """A fix question starts the fix graph at once and returns its id with the decision."""
    if decision.get("kind") == "remediate" and decision.get("status") != "running":
        remediation = get_remediations().start(decision["chat_id"], decision, _who(principal))
        store = default_store()
        store.claim("decisions", decision["id"], {"kind": "remediate"}, {"status": "running", "remediation_id": remediation["id"]})
        decision = {**decision, "status": "running", "remediation_id": remediation["id"], "remediation": remediation}
    return decision
