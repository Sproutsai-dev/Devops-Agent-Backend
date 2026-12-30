"""Decision, choice, run-gate, approval, outbox, system-state and remediation routes.

All routes are under {api_prefix}/internal and need the console's token (current_principal).
The console forwards the signed-in person's id and role in x-ops-user and x-ops-role.
"""

from __future__ import annotations

import json

from typing import Any, Callable, Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from app.decide.context import ChatContextStore
from app.decide.gates import (
    GateError,
    abort_gate,
    authorize_rollback,
    authorize_undo,
    extend,
    record_output,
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


class ExecuteIn(BaseModel):
    plan_hash: str
    live: bool = True


class ReviewIn(BaseModel):
    action: str = "confirm"
    note: str = Field(default="", max_length=2000)


class UndoIn(BaseModel):
    undo: dict[str, Any] = Field(default_factory=dict)
    live: bool = True


class OpenAskIn(BaseModel):
    question: str = Field(max_length=20000)
    ask: str = Field(default="", max_length=2000)
    progress: str = Field(default="", max_length=8000)
    decision_id: str = ""
    run_id: str = ""


class DecideIn(BaseModel):
    chat_id: str
    question: str = Field(max_length=20000)
    client_turn_id: str = ""
    # The question came from another agent through the deploy API: it may start a deploy and nothing else.
    deploy_only: bool = False
    approve_production: bool = True


class ChooseIn(BaseModel):
    option_id: str = ""
    # Several options submitted together, on a card that allows it.
    option_ids: list[str] = Field(default_factory=list, max_length=20)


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


class RollbackIn(BaseModel):
    job: str
    tag: str
    digest: str
    gold_digest: str = ""
    failing_digest: str = ""
    reason: str = Field(default="", max_length=2000)
    adds_tag: bool = False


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


class LoopReviewIn(BaseModel):
    action: str = "confirm"
    note: str = Field(default="", max_length=2000)


class WatchIn(BaseModel):
    run_id: str = ""
    service: str
    digest: str = ""
    chat_id: str = ""
    decision_id: str = ""
    baseline: Optional[int] = None
    rollback: list[dict[str, Any]] = Field(default_factory=list)
    rollback_preapproved: bool = False


class GrantIn(BaseModel):
    grant: str = ""
    step: dict[str, Any]


class LearnIn(BaseModel):
    run: dict[str, Any]


class FeedbackIn(BaseModel):
    rating: str = Field(pattern="^(up|down)$")
    note: str = Field(default="", max_length=2000)


class LearnRecallIn(BaseModel):
    question: str = Field(min_length=1, max_length=4000)


class RecallIn(BaseModel):
    incident: dict[str, Any]


class RunFailedIn(BaseModel):
    run_id: str = ""
    service: str = ""
    failure: dict[str, Any] = Field(default_factory=dict)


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

    # Stored knowledge -------------------------------------------------------------

    @router.get("/knowledge")
    def knowledge_status(principal: Principal = Depends(current_principal)):
        from app.decide.knowledge import sources_summary

        return {"sources": sources_summary()}

    @router.post("/knowledge/refresh")
    def knowledge_refresh(principal: Principal = Depends(current_principal)):
        if getattr(principal, "role", "") != "admin":
            raise HTTPException(403, "admin only")
        from app.decide.knowledge import refresh

        return {"counts": refresh()}

    @router.get("/knowledge/search")
    def knowledge_search(q: str, principal: Principal = Depends(current_principal)):
        from app.decide.knowledge import retrieve

        return {"chunks": [{k: v for k, v in c.items() if k != "text"} | {"preview": c["text"][:300]} for c in retrieve(q)]}

    @router.get("/chats/{chat_id}/progress")
    def planning_progress(chat_id: str, after: int = 0, principal: Principal = Depends(current_principal)):
        """What the planner is doing for this chat's message, asked by the console while it waits."""
        from app.decide.progress import read

        return read(chat_id, after)

    # Decisions and choices --------------------------------------------------------

    @router.post("/decide")
    def decide(body: DecideIn, principal: Principal = Depends(current_principal)):
        try:
            decision = get_service().decide(body.chat_id, body.question, _who(principal), body.client_turn_id)
        except DecisionError as exc:
            raise _fail(exc)
        if body.deploy_only:
            # No fix loop starts from here, whatever was asked.
            return get_service().hold_for_approval(decision["id"]) if body.approve_production else decision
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
            decision = get_service().choose(chat_id, choice_id, body.option_ids or body.option_id, _who(principal))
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

    @router.post("/runs/{run_id}/rollback/authorize")
    def authorize_release_rollback(run_id: str, body: RollbackIn, principal: Principal = Depends(current_principal)):
        """The release monitor asks before it rolls one crashing service back. The release's own approval covers it."""
        return authorize_rollback(run_id, body.model_dump(), _who(principal))

    @router.post("/runs/{run_id}/steps/{step_id}/execute")
    def execute_step(run_id: str, step_id: int, body: ExecuteIn, principal: Principal = Depends(current_principal)):
        """Steps the backend runs itself (AWS). The approved step is taken from the decision, never from the caller."""
        found = get_gate(run_id)
        decision = get_service().get(str((found or {}).get("decision_id") or ""))
        if not found or not decision:
            raise HTTPException(404, "unknown run")
        step = next((s for s in decision.get("steps") or [] if int(s.get("id") or 0) == int(step_id)), None)
        if step is None:
            raise HTTPException(404, f"step {step_id} is not in the decided plan")
        auth = authorize(run_id, step_id, step, body.plan_hash)
        if not auth.get("ok"):
            return {"ok": False, "summary": f"Not run: {auth.get('reason')}"}
        from app.connectors import aws
        from app.decide.planner import _json_args

        args = {k: v for k, v in (step.get("args") or {}).items() if not str(k).startswith("_") and k != "undo"}
        write = bool(auth.get("write"))
        if write and not (body.live and auth.get("live_writes", True)):
            return {"ok": True, "summary": f"Would run {step.get('tool')} {json.dumps(args)[:400]}. Live writes are off, so AWS was not changed."}
        if step.get("tool") == "aws.call":
            service, operation, params, region = str(args.get("service") or ""), str(args.get("operation") or ""), _json_args(args.get("params")), str(args.get("region") or "")
            if write:
                # The plan said this would be new: if it is already there, stop instead of improvising.
                pre = aws.precheck(service, operation, params, region)
                if not pre.get("ok"):
                    return pre
            result = aws.call(service, operation, params, region)
            if write and result.get("ok"):
                record_output(run_id, step_id, {"data": result.get("data")})
            return result
        if step.get("tool") == "aws.route53_record":
            before = aws.route53_current(str(args.get("zone") or ""), str(args.get("name") or ""), str(args.get("type") or "A")) if write else {}
            result = aws.route53_record(
                str(args.get("action") or "upsert"), str(args.get("zone") or ""), str(args.get("name") or ""), str(args.get("type") or "A"),
                str(args.get("value") or ""), int(str(args.get("ttl") or "300") or 300),
            )
            if write and result.get("ok"):
                record_output(run_id, step_id, {"before": before, **(result.get("data") or {})})
            return result
        raise HTTPException(400, f"{step.get('tool')} is not run by the backend")

    @router.post("/decisions/{decision_id}/feedback")
    def decision_feedback(decision_id: str, body: FeedbackIn, principal: Principal = Depends(current_principal)):
        """Thumbs up or down on an answer, with an optional note. The next similar question is planned with it."""
        try:
            return get_service().feedback(decision_id, _who(principal), body.rating, body.note)
        except DecisionError as exc:
            raise HTTPException(exc.status, exc.detail)

    @router.post("/decisions/{decision_id}/review")
    def review_decision(decision_id: str, body: ReviewIn, principal: Principal = Depends(current_principal)):
        """A plan below the review threshold: the person confirms it (then an admin approves it) or asks for a change."""
        try:
            return get_service().review(decision_id, _who(principal), body.action, body.note)
        except DecisionError as exc:
            raise HTTPException(exc.status, exc.detail)

    @router.post("/runs/{run_id}/abort")
    def abort_run(run_id: str, principal: Principal = Depends(current_principal)):
        """Stop a run. Nothing further is authorized; the undo steps approved with the plan may run. Idempotent."""
        try:
            return abort_gate(run_id, _who(principal))
        except GateError as exc:
            raise _fail(exc)

    @router.post("/runs/{run_id}/steps/{step_id}/undo/authorize")
    def authorize_undo_step(run_id: str, step_id: int, body: UndoIn, principal: Principal = Depends(current_principal)):
        return authorize_undo(run_id, step_id, body.undo)

    @router.post("/runs/{run_id}/steps/{step_id}/undo")
    def undo_step(run_id: str, step_id: int, body: UndoIn, principal: Principal = Depends(current_principal)):
        """Undo one AWS step during an abort: wait until AWS has finished it, undo it, then check it is gone."""
        found = get_gate(run_id)
        if not found:
            raise HTTPException(404, "unknown run")
        registered = next((s for s in found.get("steps") or [] if int(s.get("id") or 0) == int(step_id)), None)
        undo = (registered or {}).get("undo") or {}
        auth = authorize_undo(run_id, step_id, undo)
        if not auth.get("ok"):
            return {"ok": False, "summary": f"Not undone: {auth.get('reason')}"}
        decision = get_service().get(str(found.get("decision_id") or "")) or {}
        step = next((s for s in decision.get("steps") or [] if int(s.get("id") or 0) == int(step_id)), {})
        if not (body.live and auth.get("live_writes", True)):
            return {"ok": True, "summary": f"Would undo step {step_id} with {json.dumps(undo)[:400]}. Live writes are off, so AWS was not changed."}
        from app.connectors import aws
        from app.decide.planner import _json_args

        out = ((found.get("outputs") or {}).get(str(step_id)) or {})
        lines: list[str] = []
        sargs = step.get("args") or {}
        if undo.get("tool") == "aws.route53_record":
            waited = aws.route53_wait(str(out.get("change_id") or ""))
            if waited.get("summary"):
                lines.append(waited["summary"])
            before = out.get("before") or {}
            uargs = undo.get("args") or {}
            if before.get("value"):
                res = aws.route53_record("upsert", str(uargs.get("zone") or ""), str(uargs.get("name") or ""), str(uargs.get("type") or "A"), str(before["value"]), int(before.get("ttl") or 300))
                lines.append(f"Put the record back to {before['value']}. " + res.get("summary", ""))
            else:
                res = aws.route53_record("delete", str(uargs.get("zone") or ""), str(uargs.get("name") or ""), str(uargs.get("type") or "A"), str(uargs.get("value") or ""), int(str(uargs.get("ttl") or "300") or 300))
                lines.append(res.get("summary", ""))
            return {"ok": bool(res.get("ok")), "summary": "\n".join(x for x in lines if x)}
        if undo.get("tool") == "aws.call":
            service, operation = str(sargs.get("service") or ""), str(sargs.get("operation") or "")
            params, region = _json_args(sargs.get("params")), str(sargs.get("region") or "")
            data = out.get("data")
            waited = aws.wait_done(service, operation, params, data, region)
            if waited.get("summary"):
                lines.append(waited["summary"])
            if not waited.get("ok"):
                return {"ok": False, "summary": "\n".join(lines)}
            uargs = undo.get("args") or {}
            res = aws.call(str(uargs.get("service") or ""), str(uargs.get("operation") or ""), aws.resolve_undo(uargs, data), str(uargs.get("region") or region))
            lines.append(res.get("summary", ""))
            if res.get("ok"):
                gone = aws.wait_gone(service, operation, params, data, region)
                if gone.get("summary"):
                    lines.append(gone["summary"])
                return {"ok": bool(gone.get("ok", True)), "summary": "\n".join(x for x in lines if x)}
            return {"ok": False, "summary": "\n".join(x for x in lines if x)}
        raise HTTPException(400, f"{undo.get('tool')} is not undone by the backend")

    @router.get("/aws/status")
    def aws_status(scan: bool = False, principal: Principal = Depends(current_principal)):
        """scan=true also tries one harmless read per service in every enabled region (Test connection)."""
        from app.connectors import aws

        return aws.status(scan=scan)

    @router.get("/aws/inventory")
    def aws_inventory(principal: Principal = Depends(current_principal)):
        """What the account holds in every enabled region (cached 15 minutes), for Fleet and Integrations."""
        from app.connectors import aws
        from app.connectors.aws_scan import cached_scan

        inv = aws.inventory()
        if inv is None:
            return {"connected": False}
        scan = cached_scan() or {}
        return {"connected": True, "scanned_at": scan.get("scanned_at", ""), "matrix": scan.get("matrix") or [], **inv}

    @router.get("/audit/{cloud}")
    def audit_cloud(cloud: str, principal: Principal = Depends(current_principal)):
        """The AWS or Google Cloud part of the security audit. Reads only."""
        from app.connectors import aws_audit, gcp_audit

        if cloud not in {"aws", "gcp"}:
            raise HTTPException(404, "unknown cloud")
        return (aws_audit if cloud == "aws" else gcp_audit).run()

    @router.post("/chats/{chat_id}/open-ask")
    def open_ask(chat_id: str, body: OpenAskIn, principal: Principal = Depends(current_principal)):
        """A run stopped for a missing value: the person's next message is read as the answer, with the progress so far."""
        base = body.question.strip()
        if body.progress.strip():
            base += f"\n\nProgress so far (these steps already ran; plan only what is left):\n{body.progress.strip()}"

        def mutate(ctx: dict[str, Any]) -> None:
            ctx["open_ask"] = {"decision_id": body.decision_id, "question": base, "rounds": 1, "ask": body.ask, "run_id": body.run_id}

        ChatContextStore(default_store()).update(chat_id, mutate, owner=principal.user_id)
        return {"ok": True}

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

    # Agent loop ------------------------------------------------------------------------
    _agent_routes(router, current_principal)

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


def _agent_routes(router: APIRouter, current_principal: Callable[..., Principal]) -> None:
    """The agent loop: loops (fix, investigation, deploy watch), review and abort, grants, lessons and triggers."""

    @router.get("/agent/status")
    def agent_status(principal: Principal = Depends(current_principal)):
        from app.agentic.service import status

        return status()

    @router.get("/agent/loops")
    def agent_loops(mode: str = "", limit: int = 50, principal: Principal = Depends(current_principal)):
        return {"loops": get_remediations().list(mode=mode, limit=max(1, min(limit, 200)))}

    @router.get("/agent/loops/{rid}")
    def agent_loop(rid: str, principal: Principal = Depends(current_principal)):
        found = get_remediations().get(rid)
        if not found:
            raise HTTPException(404, "unknown loop")
        return found

    @router.post("/agent/loops/{rid}/review")
    def agent_review(rid: str, body: LoopReviewIn, principal: Principal = Depends(current_principal)):
        try:
            return get_remediations().review(rid, body.action, _who(principal), body.note)
        except RemediationError as exc:
            raise _fail(exc)

    @router.post("/agent/loops/{rid}/abort")
    def agent_abort(rid: str, principal: Principal = Depends(current_principal)):
        try:
            return get_remediations().abort(rid, _who(principal))
        except RemediationError as exc:
            raise _fail(exc)

    @router.post("/agent/watch")
    def agent_watch(body: WatchIn, principal: Principal = Depends(current_principal)):
        """Watch a deploy the console just finished. A rollback runs on its own only if an admin pre-approved it."""
        if body.rollback_preapproved and principal.role != "admin":
            raise HTTPException(403, "Only an admin can pre-approve a rollback.")
        return get_remediations().start_watch(body.model_dump(), _who(principal))

    @router.post("/agent/grants/consume")
    def agent_consume_grant(body: GrantIn, principal: Principal = Depends(current_principal)):
        """The console asks before it runs any change from the loop: the grant must match the step exactly, once."""
        from app.agentic.grants import consume

        if (body.step or {}).get("tier", "T0") == "T0":
            return {"ok": True, "reason": "a read needs no grant"}
        ok, reason = consume(None, body.grant, body.step)
        return {"ok": ok, "reason": reason}

    @router.post("/agent/learn")
    def agent_learn(body: LearnIn, principal: Principal = Depends(current_principal)):
        from app.agentic.learning import learn_from_console_run

        saved = learn_from_console_run(None, body.run)
        return {"ok": saved is not None, "key": (saved or {}).get("id", "")}

    @router.get("/agent/lessons")
    def agent_lessons(limit: int = 100, principal: Principal = Depends(current_principal)):
        from app.agentic.learning import list_lessons

        return {"lessons": list_lessons(None, limit=max(1, min(limit, 500)))}

    @router.post("/agent/lessons/recall")
    def agent_recall(body: RecallIn, principal: Principal = Depends(current_principal)):
        from app.agentic.learning import prompt_block, recall

        found = recall(None, body.incident)
        return {**found, "text": prompt_block(found)}

    @router.get("/learning/stats")
    def learning_stats(days: int = 14, principal: Principal = Depends(current_principal)):
        """Day-by-day accuracy of answers, judged by ratings, corrections and how runs ended."""
        from app.agentic.chat_learning import stats

        return stats(None, days=days)

    @router.get("/learning/attention")
    def learning_attention(limit: int = 50, principal: Principal = Depends(current_principal)):
        """Answers people judged wrong, newest first. Admins only: it shows other people's questions."""
        if principal.role != "admin":
            raise HTTPException(403, "Only an admin can see other people's corrected answers.")
        from app.agentic.chat_learning import needs_attention

        return {"turns": needs_attention(None, limit=max(1, min(limit, 200)))}

    @router.post("/learning/recall")
    def learning_recall(body: LearnRecallIn, principal: Principal = Depends(current_principal)):
        """What the planner would be told from past chats for this question (admins, for checking the learning)."""
        if principal.role != "admin":
            raise HTTPException(403, "Only an admin can read what was learned from other people's chats.")
        from app.agentic.chat_learning import recall_for_question, similar

        found = similar(None, body.question)
        return {"text": recall_for_question(None, body.question), "good": [r.get("id") for r in found["good"]], "bad": [r.get("id") for r in found["bad"]]}

    @router.get("/agent/triggers")
    def agent_triggers(limit: int = 50, principal: Principal = Depends(current_principal)):
        from app.decide.store import default_store

        return {"triggers": default_store().find("agent_triggers", {}, sort_key="last_seen_at", descending=True, limit=max(1, min(limit, 200)))}

    @router.post("/agent/triggers/run-failed")
    def agent_run_failed(body: RunFailedIn, principal: Principal = Depends(current_principal)):
        """A console run failed: open an investigation on its own (deduplicated)."""
        from app.agentic.triggers import from_failed_run, handle

        return {"investigations": handle(from_failed_run(body.model_dump()))}


def _with_remediation(decision: dict[str, Any], principal: Principal) -> dict[str, Any]:
    """A fix question starts the fix graph at once and returns its id with the decision."""
    if decision.get("kind") == "remediate" and decision.get("status") != "running":
        remediation = get_remediations().start(decision["chat_id"], decision, _who(principal))
        store = default_store()
        store.claim("decisions", decision["id"], {"kind": "remediate"}, {"status": "running", "remediation_id": remediation["id"]})
        decision = {**decision, "status": "running", "remediation_id": remediation["id"], "remediation": remediation}
    return decision
