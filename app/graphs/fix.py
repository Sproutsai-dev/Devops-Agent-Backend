"""The fix graph: investigate and fix a failure in rounds until it is fixed or a budget runs out.

    gather -> diagnose -> classify --(writes by a member)--> approval (interrupt) -> execute -> verify
       ^                     |                                                         |
       |                     +--(nothing to run / stop)--> END                         |
       +---------------------------------(not fixed, budget left)----------------------+

Budgets: 8 rounds, 20 commands, 30 minutes, and the same error twice in a row stops the loop.
An admin's write steps run without approval; a member's write steps wait for an admin.
Every round is written to the remediations collection so the chat can show it.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from typing import Any, Callable, Literal, Optional, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from pydantic import BaseModel, Field

from app.decide.jenkins import never_touch
from app.decide.planner import WRITE_TOOLS, ssh_tier
from app.graphs.tools import Executor, evidence_tools

logger = logging.getLogger(__name__)

MAX_ROUNDS = 8
MAX_COMMANDS = 20
MAX_SECONDS = 30 * 60

FIX_TOOLS = frozenset({"jenkins.build", "jenkins.set_tag", "vm.containers", "vm.ssh", "vm.status", "logs.search", "jenkins.query", "azure.health", "prom.query"})


class FixStep(BaseModel):
    tool: Literal["jenkins.build", "jenkins.set_tag", "vm.containers", "vm.ssh", "vm.status", "logs.search", "jenkins.query", "azure.health", "prom.query"]
    job: str = Field(default="", description="Jenkins job full name, only for jenkins tools.")
    args: dict[str, str] = Field(default_factory=dict, description="Tool arguments: machine, command, action, targets, service, tag, group.")
    why: str = Field(default="", description="One sentence: what this step changes or checks and why.")


class Diagnosis(BaseModel):
    cause: str = Field(description="The most likely cause, in one or two sentences, grounded in the evidence.")
    confidence: int = Field(ge=0, le=100, description="How sure the cause is right, 0-100.")
    fixed: bool = Field(default=False, description="True only when the evidence shows the problem is already gone.")
    steps: list[FixStep] = Field(default_factory=list, description="The next commands to run this round, at most 4.")
    verify: Optional[FixStep] = Field(default=None, description="One read step that shows whether the fix worked.")
    stop_reason: str = Field(default="", description="Set when no safe next step exists and a person must act.")


class FixState(TypedDict, total=False):
    remediation_id: str
    chat_id: str
    failure: dict[str, Any]
    question: str
    service: str
    requester_role: str
    round: int
    commands: int
    started: float
    evidence: list[dict[str, str]]
    diagnosis: dict[str, Any]
    planned: list[dict[str, Any]]
    rejected: list[dict[str, str]]
    approval: dict[str, Any]
    results: list[dict[str, Any]]
    rounds: list[dict[str, Any]]
    last_signature: str
    repeats: int
    status: str
    stop_reason: str


Record = Callable[[FixState], None]


def signature(error: Any) -> str:
    text = str(error or "")
    text = re.sub(r"\d+", "#", text.lower())
    return hashlib.sha1(text[:500].encode()).hexdigest()[:12]


def _evidence_plan(state: FixState) -> list[tuple[str, dict[str, Any]]]:
    failure = state.get("failure") or {}
    system = str(failure.get("system") or "")
    args = failure.get("args") or {}
    service = state.get("service") or args.get("service") or failure.get("service") or ""
    machine = args.get("machine") or failure.get("machine") or ""
    plan: list[tuple[str, dict[str, Any]]] = []
    if system == "jenkins" or failure.get("job"):
        plan.append(("jenkins_console", {"job": failure.get("job", ""), "build": str(failure.get("build") or "")}))
    if machine:
        plan.append(("vm_status", {"machine": machine, "service": service}))
    if service:
        plan.append(("read_logs", {"service": service, "query": "error"}))
        plan.append(("service_metrics", {"service": service}))
    if system == "azure":
        plan.append(("azure_health", {"group": args.get("group", "")}))
    # Steps the last round ran are read again through verify; previous outputs are already in the evidence.
    return plan[:4]


def build_fix_graph(execute: Executor, model: Any, record: Record, checkpointer: Any):
    def gather(state: FixState) -> dict[str, Any]:
        tools = evidence_tools(execute, {"remediation_id": state.get("remediation_id"), "chat_id": state.get("chat_id")})
        evidence = []
        for name, args in _evidence_plan(state):
            try:
                text = tools[name].invoke(args)
            except Exception as exc:
                text = f"[read failed: {type(exc).__name__}]"
            evidence.append({"tool": name, "args": str(args), "output": str(text)[:4000]})
        for result in (state.get("results") or [])[-4:]:
            evidence.append({"tool": f"last round: {result.get('tool')}", "args": str(result.get("args") or {}), "output": str(result.get("summary") or result.get("error") or "")[:2000]})
        return {"evidence": evidence, "round": int(state.get("round") or 0) + 1}

    def diagnose(state: FixState) -> dict[str, Any]:
        failure = state.get("failure") or {}
        if model is None:
            return {"diagnosis": _rule_diagnosis(state)}
        from langchain_core.messages import HumanMessage, SystemMessage

        prompt = [
            SystemMessage(
                content=(
                    "You fix DevOps failures in rounds. Use only the evidence. Propose at most 4 steps with the listed tools. "
                    "Prefer the smallest safe change. Shell commands are single commands without ; && or redirection. "
                    "Never delete data, never touch secrets or keys, never run a job on the never-touch list. "
                    "If nothing safe remains, leave steps empty and set stop_reason."
                )
            ),
            HumanMessage(
                content=(
                    f"Failure: {failure}\nQuestion: {state.get('question', '')}\nRound {state.get('round')} of {MAX_ROUNDS}.\n"
                    f"Earlier rounds: {[{k: r.get(k) for k in ('round', 'cause', 'outcome')} for r in state.get('rounds') or []]}\n"
                    "Evidence:\n" + "\n\n".join(f"## {e['tool']} {e['args']}\n{e['output']}" for e in state.get("evidence") or [])
                )
            ),
        ]
        try:
            result: Diagnosis = model.with_structured_output(Diagnosis).invoke(prompt)
            return {"diagnosis": result.model_dump()}
        except Exception as exc:
            logger.info("fix diagnosis failed error=%s", type(exc).__name__)
            return {"diagnosis": _rule_diagnosis(state) | {"cause": f"The model did not answer ({type(exc).__name__}); falling back to a retry rule."}}

    def classify(state: FixState) -> dict[str, Any]:
        diagnosis = state.get("diagnosis") or {}
        planned, rejected = [], []
        for index, raw in enumerate((diagnosis.get("steps") or [])[:4], start=1):
            tool = raw.get("tool", "")
            args = {k: str(v) for k, v in (raw.get("args") or {}).items()}
            job = raw.get("job") or ""
            tier = "T1" if tool in WRITE_TOOLS else "T0"
            reason = ""
            if tool not in FIX_TOOLS:
                reason = f"{tool} is not a fix tool"
            elif job and never_touch(job):
                reason = f"{job} is on the never-touch list"
            elif tool == "vm.ssh":
                tier, why = ssh_tier(args.get("command", ""))
                if tier == "T3":
                    reason = f"blocked command ({why})"
            elif tool == "vm.containers" and args.get("action") in {"rm", "remove", "prune"}:
                tier = "T2"
            if reason:
                rejected.append({"step": str(index), "tool": tool, "reason": reason})
                continue
            planned.append({"id": index, "tool": tool, "job": job, "args": args, "tier": tier, "why": raw.get("why", "")})
        return {"planned": planned, "rejected": rejected}

    def route_after_classify(state: FixState) -> str:
        diagnosis = state.get("diagnosis") or {}
        if diagnosis.get("fixed"):
            return "verify"
        if not state.get("planned"):
            return "stop"
        writes = any(s["tier"] != "T0" for s in state.get("planned") or [])
        if writes and state.get("requester_role") != "admin":
            return "approval"
        return "execute"

    def approval(state: FixState) -> dict[str, Any]:
        record({**state, "status": "awaiting_approval"})
        answer = interrupt({"remediation_id": state.get("remediation_id"), "steps": state.get("planned")})
        return {"approval": answer or {}}

    def route_after_approval(state: FixState) -> str:
        return "execute" if (state.get("approval") or {}).get("approved") else "stop"

    def execute_node(state: FixState) -> dict[str, Any]:
        results = []
        commands = int(state.get("commands") or 0)
        for step in state.get("planned") or []:
            if commands >= MAX_COMMANDS:
                results.append({**step, "ok": False, "error": {"class": "budget", "message": "Command budget used up."}})
                break
            outcome = execute(step, {"remediation_id": state.get("remediation_id"), "chat_id": state.get("chat_id"), "fix": True, "approved": True})
            commands += 1
            results.append({**step, "ok": bool(outcome.get("ok")), "summary": str(outcome.get("summary") or "")[:3000], "error": outcome.get("error")})
            if not outcome.get("ok"):
                break
        return {"results": results, "commands": commands}

    def verify(state: FixState) -> dict[str, Any]:
        diagnosis = state.get("diagnosis") or {}
        failure = state.get("failure") or {}
        check = diagnosis.get("verify") or ({"tool": failure.get("tool"), "job": failure.get("job", ""), "args": failure.get("args") or {}} if failure.get("tool") and failure.get("tool") not in WRITE_TOOLS else None)
        if check:
            outcome = execute({"tier": "T0", **check}, {"remediation_id": state.get("remediation_id"), "chat_id": state.get("chat_id"), "verify": True})
            ok = bool(outcome.get("ok"))
            error = outcome.get("error") or ("" if ok else outcome.get("summary"))
        else:
            # No read can show the result: the round is good when every step it ran succeeded.
            results = state.get("results") or []
            ok = bool(results) and all(r.get("ok") for r in results)
            failed = next((r for r in results if not r.get("ok")), None)
            error = (failed or {}).get("error") or ""
        sig = signature(error) if not ok else ""
        repeats = int(state.get("repeats") or 0) + 1 if sig and sig == state.get("last_signature") else 0
        rounds = list(state.get("rounds") or []) + [
            {
                "round": state.get("round"),
                "cause": diagnosis.get("cause", ""),
                "confidence": diagnosis.get("confidence", 0),
                "steps": state.get("planned") or [],
                "rejected": state.get("rejected") or [],
                "results": state.get("results") or [],
                "outcome": "fixed" if ok else "not_fixed",
                "error": str(error)[:500] if error else "",
            }
        ]
        status = "fixed" if ok else "running"
        stop_reason = ""
        if not ok:
            if repeats >= 1:
                status, stop_reason = "stopped", "The same error came back twice in a row."
            elif int(state.get("round") or 0) >= MAX_ROUNDS:
                status, stop_reason = "stopped", f"{MAX_ROUNDS} rounds were used."
            elif int(state.get("commands") or 0) >= MAX_COMMANDS:
                status, stop_reason = "stopped", f"{MAX_COMMANDS} commands were used."
            elif time.time() - float(state.get("started") or time.time()) > MAX_SECONDS:
                status, stop_reason = "stopped", "30 minutes passed."
        update = {"rounds": rounds, "status": status, "stop_reason": stop_reason, "last_signature": sig, "repeats": repeats, "results": state.get("results") or []}
        record({**state, **update})
        return update

    def route_after_verify(state: FixState) -> str:
        return "gather" if state.get("status") == "running" else END

    def stop(state: FixState) -> dict[str, Any]:
        diagnosis = state.get("diagnosis") or {}
        if state.get("approval") and not (state.get("approval") or {}).get("approved"):
            reason = "An admin rejected the fix steps."
        else:
            reason = diagnosis.get("stop_reason") or ("Every proposed step was refused: " + "; ".join(r["reason"] for r in state.get("rejected") or []) if state.get("rejected") else "No safe next step was found.")
        rounds = list(state.get("rounds") or []) + [{"round": state.get("round"), "cause": diagnosis.get("cause", ""), "confidence": diagnosis.get("confidence", 0), "steps": [], "rejected": state.get("rejected") or [], "results": [], "outcome": "stopped", "error": ""}]
        update = {"status": "stopped", "stop_reason": reason, "rounds": rounds}
        record({**state, **update})
        return update

    graph = StateGraph(FixState)
    graph.add_node("gather", gather)
    graph.add_node("diagnose", diagnose)
    graph.add_node("classify", classify)
    graph.add_node("approval", approval)
    graph.add_node("execute", execute_node)
    graph.add_node("verify", verify)
    graph.add_node("stop", stop)
    graph.add_edge(START, "gather")
    graph.add_edge("gather", "diagnose")
    graph.add_edge("diagnose", "classify")
    graph.add_conditional_edges("classify", route_after_classify, {"approval": "approval", "execute": "execute", "verify": "verify", "stop": "stop"})
    graph.add_conditional_edges("approval", route_after_approval, {"execute": "execute", "stop": "stop"})
    graph.add_edge("execute", "verify")
    graph.add_conditional_edges("verify", route_after_verify, {"gather": "gather", END: END})
    graph.add_edge("stop", END)
    return graph.compile(checkpointer=checkpointer)


_TRANSIENT = re.compile(r"(timeout|timed out|503|502|504|connection reset|temporarily|rate limit|429)", re.I)


def _rule_diagnosis(state: FixState) -> dict[str, Any]:
    """Without a model: retry a transient failure once, otherwise stop and hand it to a person."""
    failure = state.get("failure") or {}
    message = f"{failure.get('error_class', '')} {failure.get('message', '')}"
    if _TRANSIENT.search(message) and int(state.get("round") or 0) <= 1 and failure.get("tool"):
        step = {"tool": failure.get("tool"), "job": failure.get("job", ""), "args": failure.get("args") or {}, "why": "The error looks transient, so the failed step is retried once."}
        return {"cause": "A transient error (timeout or a 5xx answer).", "confidence": 60, "fixed": False, "steps": [step], "verify": None, "stop_reason": ""}
    return {"cause": "No model is configured to diagnose this failure.", "confidence": 0, "fixed": False, "steps": [], "verify": None, "stop_reason": "The failure is not transient and no model is configured, so a person needs to look at it."}
