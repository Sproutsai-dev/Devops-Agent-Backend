"""Claude plans a question from the snapshot and the tool catalogue; code checks every part of the plan.

Claude returns an intent, steps with args, and for every target the snapshot id it relies on, a
confidence and a reason (or a choice question when the question is truly ambiguous, or a short reply).
Code then checks: every cited id exists in the snapshot, every machine/service/job arg is one of them,
the tools fit the intent, commands pass the shell tiers, never-touch jobs are refused, and a write needs
the person's own write verb. A plan that fails is sent back once with the errors; a second failure, a
timeout, or no model at all makes the caller use the rules planner instead.
"""

from __future__ import annotations

import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from app.decide.catalog import CATALOG, PLANNER_TOOLS_BY_INTENT, catalog_prompt
from app.decide.intents import WRITE_INTENTS, score_intents
from app.decide.jenkins import never_touch
from app.decide.planner import WRITE_TOOLS, Outcome, tier_of, validate_steps
from app.decide.rules import Candidate, Resolution
from app.decide.snapshot import snapshot_ids, to_prompt

logger = logging.getLogger(__name__)

PLAN_TIMEOUT = float(os.environ.get("DECIDE_PLAN_TIMEOUT", "20"))
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="claude-plan")

PlannerIntent = Literal["cost_review", "azure", "cost", "metrics", "health", "logs", "jenkins_read", "ssh", "containers", "operate", "edge", "answer", "reply"]


class Arg(BaseModel):
    name: str
    value: str


class Cite(BaseModel):
    kind: Literal["machine", "service", "host", "group", "job", "datasource", "figure"] = Field(description="What the target is.")
    id: str = Field(description="The snapshot id, e.g. machine:dgx-1, service:qwen36-prod, job:Sprouts/x. For kind figure: the turn it comes from, e.g. turn:-2.")
    confidence: int = Field(description="100 only when the question names it or the chat is clearly about it; lower when you inferred it.")
    reason: str = Field(description="One short sentence: why this target.")


class Step(BaseModel):
    tool: str
    args: list[Arg] = Field(default_factory=list)
    job: str = ""
    targets: list[Cite] = Field(default_factory=list)


class Option(BaseModel):
    name: str = Field(description="The snapshot id or the exact value the person would pick.")
    why: str


class PlanOut(BaseModel):
    """The plan for one question."""

    intent: PlannerIntent
    kind: Literal["plan", "choice", "reply"] = Field(description="plan with steps; choice only when two or more targets fit equally; reply when no tool can help (say why and what to ask).")
    steps: list[Step] = Field(default_factory=list)
    choice_kind: str = Field(default="", description="For a choice: machine, service, job, group or intent.")
    choice_question: str = ""
    options: list[Option] = Field(default_factory=list)
    reply: str = ""
    reasoning: str = Field(default="", description="One or two sentences on how the plan follows from the question and the snapshot.")


SYSTEM = """You plan one DevOps chat question for the Sprouts ops console. You never run anything; code checks your plan and then runs it.
Use only targets that exist in the snapshot below and cite their ids. Prefer the data the person already has in this chat:
a follow-up whose answer is arithmetic on figures in recent_turns is one report.answer step (show the arithmetic), not a new review.
Pick the fewest steps that answer the question (at most 4). Read before writing; a write (vm.containers, or vm.ssh with a changing command)
only when the person asked for that change. Never default to a service the question does not name. If a name is close to one target, use it;
if two or more fit equally, return kind=choice with up to 4 options (snapshot ids). If nothing fits, return kind=reply saying what was searched.
Machine args are machine ids without the "machine:" prefix; service args are names without "service:"; job is the path without "job:".
"""


def _args(step: Step) -> dict[str, str]:
    return {a.name: str(a.value) for a in step.args if a.name}


def asks_for_write(question: str) -> bool:
    return any(item.intent in WRITE_INTENTS and item.score >= 40 for item in score_intents(question))


def check_plan(out: PlanOut, snap: dict[str, Any], question: str) -> list[str]:
    """Every reason the plan cannot run. Empty means it may run (subject to the approval gate)."""
    errors: list[str] = []
    ids = snapshot_ids(snap)
    machines = {i.split(":", 1)[1] for i in ids if i.startswith("machine:")}
    services = {i.split(":", 1)[1] for i in ids if i.startswith("service:")}
    jobs = {i.split(":", 1)[1] for i in ids if i.startswith("job:")}
    if out.kind == "reply":
        return [] if out.reply.strip() else ["kind=reply needs the reply text"]
    if out.kind == "choice":
        if len(out.options) < 2:
            errors.append("a choice needs at least two options")
        for o in out.options:
            if ":" in o.name and o.name not in ids:
                errors.append(f"option {o.name} is not in the snapshot")
        return errors
    if not out.steps:
        return ["kind=plan needs at least one step"]
    if len(out.steps) > 6:
        errors.append("at most 6 steps")
    allowed = PLANNER_TOOLS_BY_INTENT.get(out.intent, frozenset())
    write_ok = asks_for_write(question)
    for n, step in enumerate(out.steps, start=1):
        args = _args(step)
        spec = CATALOG.get(step.tool)
        if spec is None:
            errors.append(f"step {n}: {step.tool} is not a tool")
            continue
        if step.tool not in allowed:
            errors.append(f"step {n}: {step.tool} does not fit intent {out.intent} (allowed: {', '.join(sorted(allowed))})")
        for req in spec["required"]:
            if not args.get(req):
                errors.append(f"step {n}: {step.tool} needs {req}")
        for cite in step.targets:
            if cite.kind != "figure" and cite.id not in ids:
                errors.append(f"step {n}: cited {cite.id}, which is not in the snapshot")
            if cite.confidence < 80:
                errors.append(f"step {n}: {cite.id} is only {cite.confidence}% sure; ask a choice instead of guessing")
        machine = args.get("machine") or args.get("host") or ""
        if machine and machine not in machines:
            errors.append(f"step {n}: machine {machine} is not in the snapshot")
        service = args.get("service") or ""
        # A container or unit on a server (nginx) need not be a scraped service; a metrics or logs read must be.
        if step.tool in {"prom.query", "obs.service_health", "logs.search"} and service and service != "all" and service not in services:
            errors.append(f"step {n}: service {service} is not in the snapshot")
        job = step.job or args.get("job") or ""
        if job and job not in jobs:
            errors.append(f"step {n}: job {job} is not a Jenkins job")
        if job and never_touch(job):
            errors.append(f"step {n}: {job} is on the never-touch list")
        if step.tool in WRITE_TOOLS and not write_ok:
            errors.append(f"step {n}: {step.tool} changes something, and the question does not ask for a change")
        if step.tool == "vm.ssh":
            from app.decide.planner import ssh_tier

            tier, why = ssh_tier(args.get("command") or "")
            if tier == "T3":
                errors.append(f"step {n}: command refused ({why})")
            elif tier != "T0" and not write_ok:
                errors.append(f"step {n}: '{args.get('command')}' changes the server ({why}); the question only asks to read")
    steps = [{"tool": s.tool, "args": _args(s), "job": s.job} for s in out.steps]
    for row in validate_steps(out.intent, {"allowed_tools": sorted(allowed), "writes": write_ok}, steps):
        errors.append(f"step {row['step']}: {row['reason']}")
    return errors


def to_outcome(out: PlanOut, question: str) -> Outcome:
    intent = "reply" if out.intent == "reply" else out.intent
    intent_res = Resolution("intent", "pick", 100, "claude_planned", Candidate(intent, 100, out.reasoning[:200] or "planned from the snapshot"), [])
    if out.kind == "reply":
        return Outcome("reply", intent, resolutions=[intent_res], reply=out.reply)
    if out.kind == "choice":
        options = [{"id": f"o{i + 1}", "name": o.name.split(":", 1)[-1] if ":" in o.name else o.name, "score": 60, "why": o.why} for i, o in enumerate(out.options[:4])]
        kind = out.choice_kind or "target"
        res = Resolution(kind, "ask", 69, "claude_choice", None, [Candidate(o["name"], 60, o["why"]) for o in options], reason=out.reasoning)
        return Outcome("choice", intent, resolutions=[intent_res, res], choice={"kind": kind, "question": out.choice_question or f"Which {kind}?", "reason": out.reasoning, "options": options})
    resolutions = [intent_res]
    bindings: dict[str, dict[str, Any]] = {}
    steps: list[dict[str, Any]] = []
    seen: set[str] = set()
    for n, s in enumerate(out.steps, start=1):
        args = _args(s)
        if s.tool in {"logs.search", "prom.query"}:
            args.setdefault("question", question)
        step = {"id": n, "tool": s.tool, "tier": tier_of(s.tool, args, s.job), "args": args, "confidence": 100, "cites": [c.id for c in s.targets]}
        if s.job:
            step["job"] = s.job
        if s.tool == "vm.ssh":
            from app.decide.planner import ssh_tier

            step["tier"] = ssh_tier(args.get("command") or "")[0]
        steps.append(step)
        for c in s.targets:
            if c.id in seen:
                continue
            seen.add(c.id)
            name = c.id.split(":", 1)[-1]
            resolutions.append(Resolution(c.kind, "pick", 100, "claude_cited", Candidate(name, c.confidence, f"{c.reason} (cites {c.id})"), []))
            key = {"machine": "machine", "service": "service", "job": "job", "group": "resource_group", "datasource": "datasource"}.get(c.kind)
            if key and key not in bindings:
                bindings[key] = {"value": name, "source": "claude_cited"}
    return Outcome("plan", intent, steps=steps, resolutions=resolutions, bindings=bindings)


def plan_with_claude(model: Any, question: str, snap: dict[str, Any], history: list[Any], pinned: dict[str, Any], timeout: float = PLAN_TIMEOUT) -> tuple[Optional[Outcome], str]:
    """(outcome, note). outcome is None when the caller should fall back to the rules planner."""
    if model is None:
        return None, "no model configured"
    from langchain_core.messages import HumanMessage, SystemMessage

    structured = model.with_structured_output(PlanOut)
    picked = "".join(f"\nThe person already chose {k}: {v.get('name')}." for k, v in (pinned or {}).items())
    base = [
        SystemMessage(content=SYSTEM + "\n" + catalog_prompt() + "\nSnapshot:\n" + to_prompt(snap)),
        *history,
        HumanMessage(content=question + picked),
    ]
    messages = list(base)
    for attempt in (1, 2):
        try:
            out: PlanOut = _pool.submit(structured.invoke, messages).result(timeout=timeout)
        except Exception as exc:
            logger.info("claude plan failed attempt=%s error=%s", attempt, type(exc).__name__)
            return None, f"the planning model did not answer ({type(exc).__name__})"
        if pinned and out.kind == "choice" and (out.choice_kind or "") in pinned:
            errors = [f"the person already chose {out.choice_kind}; plan with it"]
        else:
            errors = check_plan(out, snap, question)
        if not errors:
            outcome = to_outcome(out, question)
            return outcome, "planned by Claude" + (" after one correction" if attempt == 2 else "")
        logger.warning("claude plan rejected attempt=%s errors=%s plan=%s", attempt, errors[:4], out.model_dump_json()[:700])
        messages = base + [HumanMessage(content="Your plan did not pass the checks:\n- " + "\n- ".join(errors[:12]) + "\nReturn a corrected plan.")]
    return None, "the drafted plan did not pass the checks twice"


__all__ = ["PlanOut", "Step", "Cite", "Arg", "Option", "check_plan", "plan_with_claude", "to_outcome", "asks_for_write", "PLAN_TIMEOUT"]
