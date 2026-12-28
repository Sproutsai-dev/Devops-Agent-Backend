"""A chat model that plays scripted answers, for one agent or for the whole team.

``ScriptedModel`` takes the single agent's diagnoses. With the team on, the same script is played by the agents: the
orchestrator assigns what the diagnosis says, the build agent writes its change and the review agent agrees. So one
safety test can run against both.

``TeamModel`` takes each agent's own answers, for tests of the team itself.
"""

from __future__ import annotations

from typing import Any

from app.agentic.team import BuildTurn, GoalCheck, OrchestratorTurn, PlanReview, ResearchTurn, ReviewTurn
from app.decide.planner import WRITE_TOOLS, ssh_tier

ROLES = {OrchestratorTurn: "orchestrator", ResearchTurn: "research", BuildTurn: "build", ReviewTurn: "review", GoalCheck: "goal", PlanReview: "plan_review"}


def _writes(step: dict[str, Any]) -> bool:
    if step["tool"] == "vm.ssh":
        return ssh_tier(step["args"].get("command", ""))[0] != "T0"
    return step["tool"] in WRITE_TOOLS or (step["tool"] == "aws.call" and not str(step["args"].get("operation")).startswith(("describe", "list", "get")))


class _Runner:
    def __init__(self, answer):
        self.invoke = answer


class ScriptedModel:
    def __init__(self, diagnoses):
        self.diagnoses = list(diagnoses)
        self.prompts: list[str] = []
        self.now: dict[str, Any] = {}
        self.read = False

    def with_structured_output(self, schema):
        def answer(messages):
            self.prompts.append("\n".join(str(m.content) for m in messages))
            if schema not in ROLES:
                return schema(**self.diagnoses.pop(0))
            return schema(**getattr(self, f"_{ROLES[schema]}")())

        return _Runner(answer)

    def _orchestrator(self):
        refused = "Steps that code refused" in self.prompts[-1]
        self.now = self.diagnoses.pop(0) if self.diagnoses else {"cause": "refused"} if refused else {"cause": "it works now", "confidence": 95, "fixed": True}
        self.read = False
        base = {k: self.now[k] for k in ("cause", "confidence", "summary", "stop_reason") if k in self.now}
        steps = self.now.get("steps") or []
        if self.now.get("fixed"):
            return {**base, "next": "goal_met"}
        if any(_writes(s) for s in steps):
            return {**base, "next": "build", "build": "make the change"}
        return {**base, "next": "research", "research": ["what do the reads say?"]} if steps else {**base, "next": "stop"}

    def _build(self):
        return {"cause": self.now.get("cause", ""), "change": next(s for s in self.now["steps"] if _writes(s)), "check": self.now.get("verify")}

    def _research(self):
        if self.read:
            return {"findings": "read", "confidence": 90}
        self.read = True
        return {"reads": [{"tool": s["tool"], "job": s.get("job", ""), "args": s["args"]} for s in self.now["steps"]]}

    def _review(self):
        return {"verdict": "approve", "confidence": 100, "summary": "right target, small change"}

    def _goal(self):
        return {"met": True, "summary": "the evidence shows it"}


class TeamModel:
    """TeamModel(orchestrator=[...], build=[...]): answers per agent, in order. An exception in the list is raised."""

    def __init__(self, **answers):
        self.answers = {role: list(rows) for role, rows in answers.items()}
        self.prompts: list[tuple[str, str]] = []

    def with_structured_output(self, schema):
        def answer(messages):
            role = ROLES.get(schema, schema.__name__)
            self.prompts.append((role, "\n".join(str(m.content) for m in messages)))
            row = self.answers[role].pop(0)
            if isinstance(row, Exception):
                raise row
            return row if isinstance(row, schema) else schema(**row)

        return _Runner(answer)

    def asked(self, role):
        return [text for who, text in self.prompts if who == role]
