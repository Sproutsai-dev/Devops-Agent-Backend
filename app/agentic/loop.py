"""The agent loop: act, observe, re-plan. Claude runs a step, reads the result, and picks the next step itself.

    start --(fix / investigate)--> gather -> think -> guard --(reads)--------------------------> act
                                     ^                  |--(change, confidence < 90)--> review -> approval -> act
                                     |                  |--(change)----------------------------> approval -> act
                                     |                  +--(nothing safe / done)--> stop -> learn -> END
                                     |
                                     |   act -> selfcheck --(deploy)--> watch -> judge --(errors rose)--> rollback
                                     |                    |                         +--(healthy)--> observe
                                     |                    +--(check failed + rollback ready)--> rollback
                                     +------------------------------ observe <---------------------------+
    start --(watch, after a console deploy)--> watch -> judge -> (rollback) -> observe -> learn -> END

Safety model (unchanged from the decision service, enforced here in code, never by the model):
  * reads (tier T0) run at once; every change waits for an admin's approval, also when an admin started the loop
    (DECIDE_ADMIN_WRITES_NEED_APPROVAL=off restores the old "an admin's own changes run at once");
  * a change below the review threshold (90, DECIDE_REVIEW_THRESHOLD) is reviewed by a person before an admin can
    approve it;
  * one change per round: after it runs, the self-checks run and Claude sees the result before choosing again;
  * an approved change runs through a single-use grant that holds a hash of exactly that step;
  * a rollback runs without a second approval only when an admin pre-approved that exact rollback together with the
    deploy; otherwise it waits for an admin like any change;
  * budgets: 8 rounds, 20 commands, 30 minutes; the same error twice in a row stops the loop.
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

from app.agentic import grants as grant_store
from app.agentic import learning, selfcheck, watch
from app.decide.jenkins import never_touch
from app.decide.logtime import log_minutes, with_log_period
from app.decide.planner import WRITE_TOOLS, ssh_tier

logger = logging.getLogger(__name__)

MAX_ROUNDS = 8
MAX_COMMANDS = 20
MAX_SECONDS = 30 * 60

READ_TOOLS = frozenset(
    {"vm.status", "logs.search", "jenkins.query", "jenkins.read_config", "jenkins.repos", "azure.health", "prom.query", "obs.service_health",
     "obs.error_rate", "obs.running_digest", "dns.check", "https.check", "aws.call", "az.call", "vm.ssh"}
)
# Changes the loop may propose. Anything else (AWS or Azure changes, DNS, nginx, cron) is planned through the chat,
# where the whole operation is reviewed and approved as one plan.
LOOP_WRITE_TOOLS = frozenset({"jenkins.build", "jenkins.set_tag", "vm.containers", "vm.ssh"})
LOOP_TOOLS = READ_TOOLS | LOOP_WRITE_TOOLS
ToolName = Literal[
    "jenkins.build", "jenkins.set_tag", "vm.containers", "vm.ssh", "vm.status", "logs.search", "jenkins.query", "jenkins.read_config", "jenkins.repos",
    "azure.health", "prom.query", "obs.service_health", "obs.error_rate", "obs.running_digest", "dns.check", "https.check", "aws.call", "az.call",
]


class LoopStep(BaseModel):
    tool: ToolName
    job: str = Field(default="", description="Jenkins job full name, only for jenkins tools.")
    args: dict[str, str] = Field(default_factory=dict, description="Tool arguments: machine, command, action, targets, service, tag, group, service/operation/params/region for aws.call, command for az.call.")
    why: str = Field(default="", description="One sentence: what this step changes or checks and why.")
    confidence: int = Field(default=100, ge=0, le=100, description="How sure this exact step is right. Below 90 when any value is inferred.")
    unsure: str = Field(default="", description="What a person should confirm, when confidence is below 90.")
    verify: str = Field(default="", description="For a vm.ssh change: one read-only command that shows the change worked.")


class Diagnosis(BaseModel):
    cause: str = Field(description="The most likely cause, in one or two sentences, grounded in the evidence.")
    confidence: int = Field(ge=0, le=100, description="How sure the cause is right, 0-100.")
    fixed: bool = Field(default=False, description="True only when the evidence shows the problem is gone (or, for an investigation, nothing is wrong).")
    steps: list[LoopStep] = Field(default_factory=list, description="The next steps: reads, and at most ONE change. You will see the change's result and its checks before choosing again.")
    verify: Optional[LoopStep] = Field(default=None, description="One read step that shows whether the problem is gone.")
    stop_reason: str = Field(default="", description="Set when no safe next step exists and a person must act.")
    summary: str = Field(default="", description="For an investigation that needs no change: what was found, for the person.")


class AgentState(TypedDict, total=False):
    remediation_id: str
    chat_id: str
    mode: str
    title: str
    incident: dict[str, Any]
    failure: dict[str, Any]
    question: str
    service: str
    requester_role: str
    requested_by: str
    round: int
    commands: int
    started: float
    evidence: list[dict[str, str]]
    lessons: dict[str, Any]
    diagnosis: dict[str, Any]
    planned: list[dict[str, Any]]
    refusals: int  # rounds in a row in which every step was refused
    deferred: list[dict[str, Any]]
    rejected: list[dict[str, str]]
    review: dict[str, Any]
    approval: dict[str, Any]
    grants: dict[str, str]
    results: list[dict[str, Any]]
    checks: list[dict[str, Any]]
    watch: dict[str, Any]
    rollback: list[dict[str, Any]]
    rollback_preapproved_by: str
    phase: str
    rounds: list[dict[str, Any]]
    last_signature: str
    repeats: int
    status: str
    stop_reason: str


Record = Callable[[AgentState], None]
Executor = Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]


def signature(error: Any) -> str:
    text = re.sub(r"\d+", "#", str(error or "").lower())
    return hashlib.sha1(text[:500].encode()).hexdigest()[:12]


def admin_writes_need_approval() -> bool:
    from app.decide.gates import admin_writes_need_approval as gate_setting

    return gate_setting()


def review_threshold() -> int:
    from app.decide.ops import review_threshold as threshold

    return threshold()


def step_tier(tool: str, args: dict[str, str], job: str = "") -> tuple[str, str]:
    """(tier, refusal). Set in code, never by the model."""
    if tool not in LOOP_TOOLS:
        return "T3", f"{tool} is not a loop tool"
    if job and never_touch(job) and tool in WRITE_TOOLS:
        return "T3", f"{job} is on the never-touch list"
    if tool == "vm.ssh":
        tier, why = ssh_tier(args.get("command", ""))
        return (tier, f"blocked command ({why})") if tier == "T3" else (tier, "")
    if tool == "aws.call":
        from app.decide.planner import tier_of

        tier = tier_of("aws.call", args)
        if tier != "T0":
            return "T3", "AWS changes are planned through the chat, where the whole operation is approved as one plan"
        return "T0", ""
    if tool == "az.call":
        from app.decide.planner import tier_of

        tier = tier_of("az.call", args)
        if tier != "T0":
            return "T3", "Azure changes are planned through the chat, where the whole operation is approved as one plan"
        return "T0", ""
    if tool == "vm.containers":
        action = str(args.get("action") or "").lower()
        if action not in {"start", "stop", "restart", "rm", "remove", "prune", "kill"}:
            return "T3", f"vm.containers needs an action: start, stop or restart (got {action or 'none'})"
        if not args.get("machine") or not (args.get("targets") or "").strip():
            return "T3", "vm.containers needs the server (machine) and the exact container names (targets)"
        if action in {"rm", "remove", "prune", "kill"}:
            return "T3", f"docker {action} is never run by the loop"
        return "T1", ""
    if tool in WRITE_TOOLS:
        return "T1", ""
    return "T0", ""


def _known() -> tuple[set[str], list[str]]:
    """The servers and Jenkins jobs that exist. Empty when a list cannot be read: then nothing is refused for its name."""
    from app.decide.providers import get_providers

    try:
        providers = get_providers()
        return {str(m.get("id")) for m in providers.fleet().items or [] if m.get("id")}, [str(j) for j in providers.jobs().items or []]
    except Exception as exc:
        logger.info("the lists of servers and jobs could not be read error=%s", type(exc).__name__)
        return set(), []


def _unknown_name(tool: str, args: dict[str, str], job: str, machines: set[str], jobs: list[str]) -> str:
    """Why a step names something that does not exist, or "". A made-up name never reaches a server or Jenkins."""
    machine = args.get("machine") or ""
    if machine and machines and machine not in machines:
        return f"there is no server called {machine}; the servers are {', '.join(sorted(machines))}"
    if tool == "vm.ssh" and not machine:
        return "vm.ssh needs the server (machine)"
    if job and jobs and job not in jobs:
        import difflib

        near = difflib.get_close_matches(job, jobs, n=3, cutoff=0.5)
        return f"there is no Jenkins job called {job}" + (f"; the closest are {', '.join(near)}" if near else "")
    return ""


def _names_block(state: AgentState) -> str:
    """The real servers, and the real Jenkins jobs of this service, so the model does not have to guess a name."""
    from app.decide.names import match_names
    from app.registry.schema import current_registry

    machines, jobs = _known()
    about = " ".join(str(x or "") for x in (state.get("service"), (state.get("failure") or {}).get("job"), state.get("question")))
    named = match_names(about, jobs, current_registry(), jobs) if jobs else None
    lines = []
    if machines:
        lines.append(f"Servers that exist (use these exact ids as machine): {', '.join(sorted(machines))}.")
    if named and named.jobs:
        lines.append(f"Jenkins jobs of this service (use these exact names as job): {', '.join(named.jobs[:15])}.")
    return "\n".join(lines)


def _evidence_plan(state: AgentState) -> list[tuple[str, dict[str, Any]]]:
    failure = state.get("failure") or {}
    incident = state.get("incident") or {}
    system = str(failure.get("system") or incident.get("system") or "")
    args = failure.get("args") or {}
    service = state.get("service") or args.get("service") or failure.get("service") or incident.get("service") or ""
    machine = args.get("machine") or failure.get("machine") or incident.get("machine") or ""
    job = failure.get("job") or incident.get("job") or ""
    # The person's words carry the time to read. Without one the console reads the last 30 minutes.
    asked = str(state.get("question") or "")
    plan: list[tuple[str, dict[str, Any]]] = []
    if system == "jenkins" or job:
        plan.append(("jenkins.query", {"job": job, "args": {"build": str(failure.get("build") or incident.get("build") or ""), "service": service}}))
    if machine and service:
        plan.append(("vm.status", {"args": {"machine": machine, "service": service}}))
    if machine and not job:
        # A problem on a named server: what runs, what stopped, and whether disk or memory is full.
        plan += [("vm.ssh", {"args": {"machine": machine, "command": command}}) for command in ("docker ps -a", "df -h", "free -m", "systemctl --failed --no-pager")]
    if service:
        plan.append(("logs.search", {"args": {"service": service, "query": "error", "question": asked}}))
        plan.append(("obs.service_health", {"args": {"service": service}}))
        plan.append(("obs.error_rate", {"args": {"service": service, "minutes": str(log_minutes(asked))}}))
    if system == "azure":
        plan.append(("azure.health", {"args": {"group": args.get("group", "")}}))
    return plan[:9]


def _short_args(result: dict[str, Any]) -> str:
    args = result.get("args") or {}
    return " ".join(str(v)[:160] for v in (args.get("machine"), args.get("command"), args.get("action"), args.get("targets"), args.get("service"), result.get("job")) if v)


def _prompt(state: AgentState) -> list[Any]:
    from langchain_core.messages import HumanMessage, SystemMessage

    mode = state.get("mode") or "fix"
    goal = {
        "fix": "Fix the failure below.",
        "investigate": "An alert or a failed build opened this investigation on its own. Find the cause. Propose a change only when the evidence shows one is needed and safe; otherwise finish with fixed=false, no steps and a summary.",
        "watch": "Watch a deploy.",
    }.get(mode, "Fix the failure below.")
    lessons = learning.prompt_block(state.get("lessons") or {})
    rounds = [
        {k: r.get(k) for k in ("round", "cause", "outcome", "error")} | {"ran": [f"{x.get('tool')} {_short_args(x)} ok={x.get('ok')} checks={x.get('verified', '')}: {str(x.get('summary') or x.get('error') or '')[:500]}" for x in r.get("results") or []]}
        for r in state.get("rounds") or []
    ]
    return [
        SystemMessage(
            content=(
                "You are the ops console's agent. You work in rounds: each round you choose the next steps, code runs them, "
                "and you see the results and the automatic checks before you choose again. Use only the evidence.\n"
                "Rules: reads first; at most ONE change per round (jenkins.build, jenkins.set_tag, vm.containers, or a changing vm.ssh); "
                "the smallest safe change. Every change waits for an admin's approval, and a change below 90 confidence is reviewed by a person first, "
                "so set confidence honestly and say in unsure what to confirm. Shell commands are single commands without ; && or redirection, "
                "and they must end on their own: docker logs --tail 200, never -f. "
                "Copy server, container and job names exactly from the evidence or the lists below; never invent one. When a name is not there, read it first (docker ps -a). "
                "Fix the cause, not the symptom: read the container's own logs and state before you restart it, and do not repeat a change that already failed. "
                "Set fixed=true only when this evidence shows the problem is gone. "
                "Never delete data, never touch secrets or keys, never run a job on the never-touch list. "
                "Reads you may use: vm.status, vm.ssh (a read command), logs.search, obs.service_health, obs.error_rate, obs.running_digest, prom.query, "
                "jenkins.query, jenkins.read_config, jenkins.repos, azure.health, dns.check, https.check, aws.call (list_/describe_/get_ calls; region 'all' when unknown), "
                "az.call (az ... list/show). If nothing safe remains, leave steps empty and set stop_reason."
            )
        ),
        HumanMessage(
            content=(
                f"Goal: {goal}\nTitle: {state.get('title', '')}\nIncident: {state.get('incident') or {}}\nFailure: {state.get('failure') or {}}\n"
                f"Question: {state.get('question', '')}\nRound {state.get('round')} of {MAX_ROUNDS}.\n"
                + (f"{names}\n" if (names := _names_block(state)) else "")
                + (f"Steps refused last round, and why: {state.get('rejected')}. Correct them or choose another step.\n" if state.get("rejected") else "")
                + (f"\n{lessons}\n" if lessons else "")
                + f"\nEarlier rounds: {rounds}\n"
                + (f"Changes you proposed last round that were held back (one change per round): {state.get('deferred')}. Propose one again only if the new evidence still calls for it.\n" if state.get("deferred") else "")
                + "Evidence:\n"
                + "\n\n".join(f"## {e['tool']} {e['args']}\n{e['output']}" for e in state.get("evidence") or [])
            )
        ),
    ]


def build_agent_graph(execute: Executor, model: Any, record: Record, checkpointer: Any, store: Any = None, sleep: Callable[[float], None] = time.sleep):
    def ctx(state: AgentState, **extra: Any) -> dict[str, Any]:
        return {"remediation_id": state.get("remediation_id"), "loop_id": state.get("remediation_id"), "chat_id": state.get("chat_id"), **extra}

    def read(state: AgentState, tool: str, args: dict[str, Any], job: str = "") -> dict[str, Any]:
        try:
            return execute({"tool": tool, "tier": "T0", "job": job, "args": {k: str(v) for k, v in args.items()}}, ctx(state, verify=True))
        except Exception as exc:
            return {"ok": False, "summary": "", "error": {"class": "error", "message": f"{type(exc).__name__}: {exc}"[:300]}}

    def start(state: AgentState) -> dict[str, Any]:
        incident = state.get("incident") or state.get("failure") or {}
        lessons = learning.recall(store, {**incident, "service": state.get("service") or incident.get("service", "")})
        return {"lessons": lessons, "phase": "watch" if state.get("mode") == "watch" else "loop"}

    def route_start(state: AgentState) -> str:
        return "watch" if state.get("mode") == "watch" else "gather"

    def gather(state: AgentState) -> dict[str, Any]:
        evidence = []
        for tool, spec in _evidence_plan(state):
            result = read(state, tool, spec.get("args") or {}, spec.get("job", ""))
            text = str(result.get("summary") or "") if result.get("ok") else f"[read failed: {(result.get('error') or {}).get('class', 'error')}] {(result.get('error') or {}).get('message') or result.get('summary') or ''}"
            evidence.append({"tool": tool, "args": str(spec), "output": text[:4000]})
        for result in (state.get("results") or [])[-6:]:
            checks = "; ".join(f"{c.get('name')}: {'pass' if c.get('ok') else 'fail' if c.get('ok') is False else 'unknown'} ({c.get('detail', '')})" for c in result.get("checks") or [])
            evidence.append({"tool": f"last round: {result.get('tool')}", "args": str(result.get("args") or {}), "output": (str(result.get("summary") or result.get("error") or "")[:1600] + (f"\nChecks: {checks}" if checks else ""))})
        return {"evidence": evidence, "round": int(state.get("round") or 0) + 1}

    def think(state: AgentState) -> dict[str, Any]:
        if model is None:
            return {"diagnosis": _rule_diagnosis(state)}
        try:
            result: Diagnosis = model.with_structured_output(Diagnosis).invoke(_prompt(state))
            return {"diagnosis": result.model_dump()}
        except Exception as exc:
            logger.info("agent loop diagnosis failed error=%s", type(exc).__name__)
            rule = {"diagnosis": _rule_diagnosis(state) | {"cause": f"The model did not answer ({type(exc).__name__}); falling back to a retry rule."}}
            if state.get("rejected"):
                rule["diagnosis"]["stop_reason"] = "Every proposed step was refused: " + "; ".join(r["reason"] for r in state["rejected"])
            return rule

    def guard(state: AgentState) -> dict[str, Any]:
        diagnosis = state.get("diagnosis") or {}
        lessons = state.get("lessons") or {}
        planned, rejected, deferred = [], [], []
        machines, jobs = _known()
        seen_write = False
        for index, raw in enumerate((diagnosis.get("steps") or [])[:6], start=1):
            tool = str(raw.get("tool", ""))
            args = {k: str(v) for k, v in (raw.get("args") or {}).items()}
            job = str(raw.get("job") or "")
            asked = str(state.get("question") or "")
            if tool == "logs.search":
                args["question"] = "\n".join(x for x in (asked, args.get("question", "")) if x)
            elif tool == "vm.ssh" and args.get("command"):
                args["command"] = with_log_period(args["command"], asked)
            tier, reason = step_tier(tool, args, job)
            reason = reason or _unknown_name(tool, args, job, machines, jobs)
            if reason:
                rejected.append({"step": str(index), "tool": tool, "reason": reason})
                continue
            confidence = max(0, min(100, int(raw.get("confidence") if raw.get("confidence") is not None else 100)))
            unsure = str(raw.get("unsure") or "")
            step = {"id": index, "tool": tool, "job": job, "args": args, "tier": tier, "why": raw.get("why", ""), "confidence": confidence, "unsure": unsure}
            if tier != "T0":
                if seen_write:
                    # One change per round: the next one is chosen after this one's result and checks are seen.
                    deferred.append({k: step[k] for k in ("tool", "job", "args", "why", "confidence", "unsure")})
                    continue
                seen_write = True
                if raw.get("verify") and tool == "vm.ssh" and ssh_tier(str(raw["verify"]))[0] == "T0":
                    step["args"]["_verify"] = str(raw["verify"])
                # The plan's confidence covers the cause too: a change for an uncertain cause is reviewed.
                step["confidence"] = min(confidence, int(diagnosis.get("confidence", 100) or 0))
                avoid = learning.should_avoid(lessons, step)
                if avoid:
                    step["confidence"] = min(step["confidence"], review_threshold() - 1)
                    step["unsure"] = (unsure + " " if unsure else "") + f"Past runs: this exact action failed {avoid['failed']} times for this incident type and never worked."
                if step["confidence"] < review_threshold() and not step["unsure"]:
                    step["unsure"] = "The cause or a value in this change is inferred; confirm it before approving."
            planned.append(step)
        update: dict[str, Any] = {"planned": planned, "rejected": rejected, "deferred": deferred, "review": {}, "approval": {}}
        update["refusals"] = int(state.get("refusals") or 0) + 1 if rejected and not planned else 0
        if diagnosis.get("fixed") and not any(s["tier"] != "T0" for s in planned):
            update["results"] = []
        return update

    def route_after_guard(state: AgentState) -> str:
        diagnosis = state.get("diagnosis") or {}
        if diagnosis.get("fixed") and not any(s["tier"] != "T0" for s in state.get("planned") or []):
            return "observe"
        if not state.get("planned"):
            # A refused step is corrected once with the reason in hand; after that a person takes over.
            again = state.get("rejected") and int(state.get("refusals") or 0) <= 1 and int(state.get("round") or 0) < MAX_ROUNDS and model is not None
            return "gather" if again else "stop"
        if not any(s["tier"] != "T0" for s in state.get("planned") or []):
            return "act"
        writes = [s for s in state.get("planned") or [] if s["tier"] != "T0"]
        if min(s.get("confidence", 100) for s in writes) < review_threshold():
            return "review"
        return "approval"

    def review(state: AgentState) -> dict[str, Any]:
        writes = [s for s in state.get("planned") or [] if s["tier"] != "T0"]
        items = [{"step": s["id"], "tool": s["tool"], "confidence": s.get("confidence", 0), "reason": s.get("unsure", "")} for s in writes]
        record({**state, "status": "needs_review", "review": {"items": items, "threshold": review_threshold()}})
        answer = interrupt({"remediation_id": state.get("remediation_id"), "review": items, "steps": state.get("planned")})
        return {"review": {"items": items, **(answer or {})}}

    def route_after_review(state: AgentState) -> str:
        return "approval" if (state.get("review") or {}).get("action") == "confirm" else "stop"

    def approval(state: AgentState) -> dict[str, Any]:
        writes = [s for s in state.get("planned") or [] if s["tier"] != "T0"]
        auto = state.get("requester_role") == "admin" and not admin_writes_need_approval()
        if auto:
            answer = {"approved": True, "by": state.get("requested_by") or "admin", "auto": True}
        else:
            record({**state, "status": "awaiting_approval"})
            answer = interrupt({"remediation_id": state.get("remediation_id"), "steps": state.get("planned")}) or {}
        issued: dict[str, str] = dict(state.get("grants") or {})
        if answer.get("approved"):
            for step in writes:
                issued[_gkey(state, step)] = grant_store.issue(store, str(state.get("remediation_id") or ""), step, str(answer.get("by") or ""), "auto (admin's own change)" if auto else "approved")
        return {"approval": answer, "grants": issued}

    def route_after_approval(state: AgentState) -> str:
        return "act" if (state.get("approval") or {}).get("approved") else "stop"

    def act(state: AgentState) -> dict[str, Any]:
        results = []
        commands = int(state.get("commands") or 0)
        watch_state = dict(state.get("watch") or {})
        for step in state.get("planned") or []:
            if _cancelled(store, state):
                results.append({**step, "ok": False, "summary": "", "error": {"class": "aborted", "message": "The loop was stopped before this step."}})
                break
            if commands >= MAX_COMMANDS:
                results.append({**step, "ok": False, "error": {"class": "budget", "message": "Command budget used up."}})
                break
            extra: dict[str, Any] = {}
            if step["tier"] != "T0":
                grant = (state.get("grants") or {}).get(_gkey(state, step), "")
                if not grant:
                    results.append({**step, "ok": False, "summary": "", "error": {"class": "refused", "message": "No admin grant for this change; it was not run."}})
                    break
                extra = {"grant": grant, "approved": True, "fix": True}
                if step["tool"] == "jenkins.build" and step["args"].get("service") and "baseline" not in watch_state:
                    # The error count just before a deploy is the baseline the watch compares against.
                    base = read(state, "obs.error_rate", {"service": step["args"]["service"], "minutes": str(int(watch.settings()["minutes"]))})
                    watch_state["baseline"] = selfcheck.error_count(str(base.get("summary") or ""))
                    watch_state["service"] = step["args"]["service"]
            outcome = execute({k: v for k, v in step.items() if k not in {"why", "confidence", "unsure"}}, ctx(state, **extra))
            commands += 1
            results.append({**step, "ok": bool(outcome.get("ok")), "summary": str(outcome.get("summary") or "")[:3000], "error": outcome.get("error")})
            if not outcome.get("ok"):
                break
        return {"results": results, "commands": commands, "watch": watch_state}

    def check(state: AgentState) -> dict[str, Any]:
        results = []
        all_checks = list(state.get("checks") or [])
        for result in state.get("results") or []:
            if result.get("tier") == "T0" or not result.get("ok"):
                results.append(result)
                continue
            rows = []
            for spec in selfcheck.checks_for(result):
                outcome = read(state, spec["step"]["tool"], spec["step"]["args"], spec["step"].get("job", ""))
                verdict = selfcheck.evaluate(spec, outcome)
                rows.append({"name": spec["name"], "tool": spec["step"]["tool"], "required": spec["required"], **verdict})
            overall = selfcheck.verdict(rows)
            all_checks.extend({**row, "step": result.get("id"), "round": state.get("round")} for row in rows)
            updated = {**result, "checks": rows, "verified": overall["status"]}
            if overall["status"] == "failed":
                names = ", ".join(f"{r['name']} ({r.get('detail', '')})" for r in overall["failed"])
                updated.update(ok=False, error={"class": "self_check", "message": f"The change ran, but its check failed: {names}"[:500]})
            results.append(updated)
        return {"results": results, "checks": all_checks[-60:]}

    def route_after_check(state: AgentState) -> str:
        results = state.get("results") or []
        deploys = [r for r in results if r.get("tool") == "jenkins.build" and r.get("tier") != "T0"]
        if state.get("phase") == "rollback":
            return "observe"
        if deploys and state.get("rollback") and any(r.get("verified") == "failed" for r in deploys):
            return "judge"
        if deploys and all(r.get("ok") for r in deploys) and (state.get("watch") or {}).get("service"):
            return "watch"
        return "observe"

    def watch_node(state: AgentState) -> dict[str, Any]:
        info = dict(state.get("watch") or {})
        service = info.get("service") or state.get("service") or ""
        if not service:
            return {"watch": {**info, "samples": [], "verdict": {"regressed": False, "verified": False, "reason": "no service to watch"}}}
        # The baseline is read before the deploy (by the loop's act step, or by the console before its deploy).
        # A reading taken now would already include the new release, so without one the absolute limit applies.
        info.setdefault("baseline", None)
        record({**state, "status": "watching", "watch": info})
        samples = list(info.get("samples") or [])
        interval = watch.settings()["interval"]
        window = str(max(1, int(interval // 60) or 1))
        for _ in range(watch.samples_planned()):
            if _cancelled(store, state):
                break
            if interval > 0:
                sleep(interval)
            errors = read(state, "obs.error_rate", {"service": service, "minutes": window})
            health = read(state, "obs.service_health", {"service": service})
            healthy = selfcheck.evaluate({"kind": "health", "expect": ""}, health).get("ok")
            samples.append({"at": time.time(), "errors": selfcheck.error_count(str(errors.get("summary") or "")), "healthy": healthy})
            info["samples"] = samples
            record({**state, "status": "watching", "watch": info})
            if watch.judge(info.get("baseline"), samples)["regressed"]:
                break
        info["verdict"] = watch.judge(info.get("baseline"), samples)
        return {"watch": info}

    def judge(state: AgentState) -> dict[str, Any]:
        info = dict(state.get("watch") or {})
        failed_check = any(r.get("verified") == "failed" for r in state.get("results") or [] if r.get("tool") == "jenkins.build")
        verdict = info.get("verdict") or {}
        if not (verdict.get("regressed") or failed_check):
            return {}
        reason = verdict.get("reason") if verdict.get("regressed") else "the deploy's own checks failed"
        steps = [dict(s, id=900 + i, tier="T1", confidence=100, why=s.get("why") or "Roll back to the image that ran before the deploy.") for i, s in enumerate(state.get("rollback") or [], start=1)]
        if not steps:
            update = {"status": "regressed", "stop_reason": f"Errors rose after the deploy ({reason}) and no rollback was prepared, so a person must act.", "phase": "done", "watch": {**info, "rollback_reason": reason}}
            record({**state, **update})
            return update
        issued = dict(state.get("grants") or {})
        pre = state.get("rollback_preapproved_by") or ""
        if pre:
            for step in steps:
                issued[_gkey(state, step)] = grant_store.issue(store, str(state.get("remediation_id") or ""), step, pre, "rollback pre-approved with the deploy")
        return {"planned": steps, "phase": "rollback", "grants": issued, "approval": {"approved": bool(pre), "by": pre, "preapproved": bool(pre)}, "watch": {**info, "rollback_reason": reason}}

    def route_after_judge(state: AgentState) -> str:
        if state.get("phase") == "rollback":
            return "act" if (state.get("approval") or {}).get("preapproved") else "approval"
        if state.get("status") == "regressed":
            return "learn"
        return "observe"

    def observe(state: AgentState) -> dict[str, Any]:
        diagnosis = state.get("diagnosis") or {}
        failure = state.get("failure") or {}
        results = state.get("results") or []
        info = state.get("watch") or {}
        mode = state.get("mode") or "fix"
        phase = state.get("phase") or "loop"
        error: Any = ""
        if phase == "rollback":
            ok = bool(results) and all(r.get("ok") for r in results)
            status = "rolled_back" if ok else "rollback_failed"
            failed = next((r for r in results if not r.get("ok")), None)
            error = (failed or {}).get("error") or ""
            stop_reason = f"Errors rose after the deploy ({info.get('rollback_reason', '')}); rolled back and the checks passed." if ok else f"The rollback did not finish cleanly: {error}"
            outcome_label = status
        elif mode == "watch" and not results:
            verdict = info.get("verdict") or {}
            status = "healthy" if verdict.get("verified") else "unverified"
            ok = status == "healthy"
            stop_reason = verdict.get("reason", "")
            outcome_label = status
        else:
            writes_ran = any(r.get("tier") != "T0" for r in results)
            stop_reason_watch = ""
            if not writes_ran and not diagnosis.get("fixed"):
                # A round of reads only: observe, then re-plan with what was read.
                ok, status, stop_reason, outcome_label = False, "running", "", "observed"
                failed_reads = [r for r in results if not r.get("ok")]
                error = (failed_reads[0].get("error") or "") if results and len(failed_reads) == len(results) else ""
            else:
                check_step = diagnosis.get("verify") or ({"tool": failure.get("tool"), "job": failure.get("job", ""), "args": failure.get("args") or {}} if failure.get("tool") and failure.get("tool") not in WRITE_TOOLS else None)
                if check_step and check_step.get("tool") in READ_TOOLS and step_tier(str(check_step.get("tool")), {k: str(v) for k, v in (check_step.get("args") or {}).items()}, str(check_step.get("job") or ""))[0] == "T0":
                    outcome = read(state, str(check_step["tool"]), check_step.get("args") or {}, str(check_step.get("job") or ""))
                    # The read answering is not enough: "Exited (1)" is a successful read of a container that is down.
                    ok = bool(outcome.get("ok")) and selfcheck.shows_working(str(check_step["tool"]), outcome)
                    error = outcome.get("error") or ("" if ok else outcome.get("summary"))
                elif results:
                    ok = all(r.get("ok") for r in results)
                    failed = next((r for r in results if not r.get("ok")), None)
                    error = (failed or {}).get("error") or ""
                else:
                    # "Fixed" is accepted only with evidence that was really read.
                    ok = bool(diagnosis.get("fixed")) and any(not str(e.get("output") or "[read failed").startswith("[read failed") for e in state.get("evidence") or [])
                    error = "" if ok else "Nothing could be read, so it is not known whether the problem is gone."
                # A change whose own self-check failed is never "fixed", whatever the final read says.
                if any(r.get("verified") == "failed" for r in results):
                    ok = False
                    error = error or next(r.get("error") for r in results if r.get("verified") == "failed")
                if info.get("verdict") and not (info["verdict"] or {}).get("verified") and any(r.get("tool") == "jenkins.build" for r in results):
                    stop_reason_watch = "The deploy ran, but the watch could not verify it: " + str((info["verdict"] or {}).get("reason", ""))
                status, stop_reason = ("fixed", stop_reason_watch) if ok else ("running", "")
                outcome_label = "fixed" if ok else "not_fixed"
                if mode == "investigate" and ok and not writes_ran:
                    status, outcome_label = "investigated", "investigated"
                    stop_reason = diagnosis.get("summary") or diagnosis.get("cause") or "Nothing needs a change."
        sig = signature(error) if not ok else ""
        repeats = int(state.get("repeats") or 0) + 1 if sig and sig == state.get("last_signature") else 0
        if status == "running":
            if repeats >= 1:
                status, stop_reason = "stopped", "The same error came back twice in a row."
            elif int(state.get("round") or 0) >= MAX_ROUNDS:
                status, stop_reason = "stopped", f"{MAX_ROUNDS} rounds were used."
            elif int(state.get("commands") or 0) >= MAX_COMMANDS:
                status, stop_reason = "stopped", f"{MAX_COMMANDS} commands were used."
            elif time.time() - float(state.get("started") or time.time()) > MAX_SECONDS:
                status, stop_reason = "stopped", "30 minutes passed."
            elif _cancelled(store, state):
                status, stop_reason = "stopped", "The loop was stopped."
        rounds = list(state.get("rounds") or []) + [
            {
                "round": state.get("round") or 1,
                "cause": diagnosis.get("cause", "") if phase != "rollback" else f"Rollback: {info.get('rollback_reason', '')}",
                "confidence": diagnosis.get("confidence", 0) if phase != "rollback" else 100,
                "steps": state.get("planned") or [],
                "rejected": state.get("rejected") or [],
                "results": results,
                "outcome": outcome_label,
                "error": str(error)[:500] if error else "",
            }
        ]
        update = {"rounds": rounds, "status": status, "stop_reason": stop_reason, "last_signature": sig, "repeats": repeats, "results": results, "planned": [] if status != "running" else state.get("planned") or []}
        record({**state, **update})
        return update

    def route_after_observe(state: AgentState) -> str:
        return "gather" if state.get("status") == "running" else "learn"

    def stop(state: AgentState) -> dict[str, Any]:
        diagnosis = state.get("diagnosis") or {}
        mode = state.get("mode") or "fix"
        status = "stopped"
        if (state.get("review") or {}).get("action") in {"change", "reject"}:
            reason = "The plan was sent back at review" + (f": {state['review'].get('note')}" if (state.get("review") or {}).get("note") else ".")
        elif state.get("approval") and not (state.get("approval") or {}).get("approved"):
            reason = "An admin rejected the change."
        elif mode == "investigate" and not state.get("rejected") and not diagnosis.get("stop_reason"):
            status = "investigated"
            reason = diagnosis.get("summary") or diagnosis.get("cause") or "The investigation found nothing that needs a change."
        else:
            reason = diagnosis.get("stop_reason") or ("Every proposed step was refused: " + "; ".join(r["reason"] for r in state.get("rejected") or []) if state.get("rejected") else "No safe next step was found.")
        rounds = list(state.get("rounds") or []) + [{"round": state.get("round"), "cause": diagnosis.get("cause", ""), "confidence": diagnosis.get("confidence", 0), "steps": [], "rejected": state.get("rejected") or [], "results": [], "outcome": status, "error": ""}]
        update = {"status": status, "stop_reason": reason, "rounds": rounds, "planned": []}
        record({**state, **update})
        return update

    def learn(state: AgentState) -> dict[str, Any]:
        incident = dict(state.get("incident") or state.get("failure") or {})
        if state.get("mode") == "watch":
            incident = {"kind": "deploy", "service": (state.get("watch") or {}).get("service") or state.get("service") or incident.get("service", "")}
        incident.setdefault("service", state.get("service") or "")
        actions = [r for round_ in state.get("rounds") or [] for r in round_.get("results") or []]
        cause = ""
        for round_ in reversed(state.get("rounds") or []):
            if round_.get("cause"):
                cause = str(round_["cause"])
                break
        learning.record(store, incident, actions, str(state.get("status") or "stopped"), cause=cause, source=f"loop:{state.get('mode') or 'fix'}")
        return {}

    graph = StateGraph(AgentState)
    for name, fn in (("start", start), ("gather", gather), ("think", think), ("guard", guard), ("review", review), ("approval", approval), ("act", act), ("check", check), ("watch", watch_node), ("judge", judge), ("observe", observe), ("stop", stop), ("learn", learn)):
        graph.add_node(name, fn)
    graph.add_edge(START, "start")
    graph.add_conditional_edges("start", route_start, {"watch": "watch", "gather": "gather"})
    graph.add_edge("gather", "think")
    graph.add_edge("think", "guard")
    graph.add_conditional_edges("guard", route_after_guard, {"observe": "observe", "stop": "stop", "act": "act", "review": "review", "approval": "approval", "gather": "gather"})
    graph.add_conditional_edges("review", route_after_review, {"approval": "approval", "stop": "stop"})
    graph.add_conditional_edges("approval", route_after_approval, {"act": "act", "stop": "stop"})
    graph.add_edge("act", "check")
    graph.add_conditional_edges("check", route_after_check, {"observe": "observe", "judge": "judge", "watch": "watch"})
    graph.add_edge("watch", "judge")
    graph.add_conditional_edges("judge", route_after_judge, {"act": "act", "approval": "approval", "learn": "learn", "observe": "observe"})
    graph.add_conditional_edges("observe", route_after_observe, {"gather": "gather", "learn": "learn"})
    graph.add_edge("stop", "learn")
    graph.add_edge("learn", END)
    return graph.compile(checkpointer=checkpointer)


def _gkey(state: AgentState, step: dict[str, Any]) -> str:
    return f"{state.get('round') or 0}:{step.get('id')}:{grant_store.step_hash(step)[:12]}"


def _cancelled(store: Any, state: AgentState) -> bool:
    rid = state.get("remediation_id")
    if not rid or store is None:
        return False
    try:
        doc = store.get("remediations", rid) or {}
    except Exception:
        return False
    return doc.get("status") in {"aborted", "stopping"} or bool(doc.get("abort"))


_TRANSIENT = re.compile(r"(timeout|timed out|503|502|504|connection reset|temporarily|rate limit|429)", re.I)


def _rule_diagnosis(state: AgentState) -> dict[str, Any]:
    """Without a model: retry a transient failure once, otherwise stop and hand it to a person."""
    failure = state.get("failure") or {}
    message = f"{failure.get('error_class', '')} {failure.get('message', '')}"
    if _TRANSIENT.search(message) and int(state.get("round") or 0) <= 1 and failure.get("tool"):
        step = {"tool": failure.get("tool"), "job": failure.get("job", ""), "args": failure.get("args") or {}, "why": "The error looks transient, so the failed step is retried once.", "confidence": 90}
        return {"cause": "A transient error (timeout or a 5xx answer).", "confidence": 90, "fixed": False, "steps": [step], "verify": None, "stop_reason": ""}
    if state.get("mode") == "investigate":
        return {"cause": "No model is configured to diagnose this.", "confidence": 0, "fixed": False, "steps": [], "verify": None, "stop_reason": "No model is configured, so the evidence was gathered and a person needs to read it.", "summary": ""}
    return {"cause": "No model is configured to diagnose this failure.", "confidence": 0, "fixed": False, "steps": [], "verify": None, "stop_reason": "The failure is not transient and no model is configured, so a person needs to look at it."}
