"""The Claude planner: snapshot citations are checked, a bad plan is re-asked once, the fast path skips the model,
and a model that fails falls back to the rules planner."""

from __future__ import annotations

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.decide.claude_planner import Arg, Cite, PlanOut, Step, check_plan
from app.decide.pipeline_pick import PipelinePick
from app.decide.providers import mock_providers, set_providers
from app.decide.service import DecisionService, set_service
from app.decide.snapshot import set_console_inventory
from app.decide.store import MemoryDocStore, set_default_store

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}
LIVE = [{"name": "qwen36-prod", "hosts": ["spark-539e"], "logs": False}]
CONSOLE = {"machines": [{"id": "dgx-1", "env": "prod", "role": "dgx", "configured": True, "key": "not_needed", "tailnet": {"name": "spark-539e", "ip": "100.0.0.1", "online": True}}], "servers": []}


class FakeStructured:
    def __init__(self, outer):
        self.outer = outer

    def invoke(self, messages):
        self.outer.calls.append(messages)
        nxt = self.outer.replies.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


class FakeModel:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls: list = []

    def with_structured_output(self, schema):
        return FakeStructured(self)


def _plan(machine="dgx-1", command="df -h", cite="machine:dgx-1"):
    return PlanOut(
        intent="ssh",
        kind="plan",
        steps=[Step(tool="vm.ssh", args=[Arg(name="machine", value=machine), Arg(name="command", value=command)], targets=[Cite(kind="machine", id=cite, confidence=100, reason="named")])],
        reasoning="disk on a named server",
    )


@pytest.fixture()
def make():
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    providers.live_services = lambda: list(LIVE)
    set_providers(providers)
    set_console_inventory(CONSOLE)
    made = []

    def build(model):
        svc = DecisionService(store=store, providers=providers, model=model, saver=InMemorySaver())
        set_service(svc)
        made.append(svc)
        return svc

    yield build
    set_default_store(None)
    set_providers(None)
    set_service(None)
    set_console_inventory(None)


def test_cited_targets_are_checked_against_the_snapshot():
    snap = {"machines": {"machine:dgx-1": {}}, "running_services": {}, "registry_services": {}, "jenkins_jobs": []}
    assert check_plan(_plan(), snap, "check disk on dgx-1") == []
    errors = check_plan(_plan(machine="dgx-9", cite="machine:dgx-9"), snap, "check disk on dgx-9")
    assert any("dgx-9" in e and "not in the snapshot" in e for e in errors)


def test_a_change_needs_the_persons_write_verb():
    snap = {"machines": {"machine:dgx-1": {}}, "running_services": {}, "registry_services": {}, "jenkins_jobs": []}
    errors = check_plan(_plan(command="systemctl restart nginx"), snap, "check disk on dgx-1")
    assert any("only asks to read" in e for e in errors)


def test_invalid_target_is_reasked_once_then_planned(make):
    model = FakeModel([_plan(machine="dgx-9", cite="machine:dgx-9"), _plan()])
    d = make(model).decide("c1", "check disk on dgx-1", ADMIN)
    assert len(model.calls) == 2
    assert "did not pass the checks" in model.calls[1][-1].content
    assert d["planner"] == "claude" and d["kind"] == "plan"
    assert d["steps"][0]["args"] == {"machine": "dgx-1", "command": "df -h"}
    assert any(r["rule"] == "claude_cited" and r["chosen"]["name"] == "dgx-1" for r in d["resolutions"])


def test_fast_path_asks_claude_only_which_pipeline(make):
    model = FakeModel([PipelinePick(decision="pick", jobs=["software-stack-pipelines/SproutsFrontend-Dev-Deploy"], confidence=99, reason="its name")])
    d = make(model).decide("c2", "deploy sprouts frontend to staging", ADMIN)
    assert ["You choose the Jenkins pipeline" in str(call[0].content) for call in model.calls[:1]] == [True]
    assert not any("snapshot" in str(call[0].content).lower() and "PlanOut" in str(call[0].content) for call in model.calls)
    assert d["planner"] in {"fast_path", "rules"}


def test_model_failure_falls_back_to_rules(make):
    model = FakeModel([TimeoutError("slow"), TimeoutError("slow")])
    d = make(model).decide("c3", "Why is qwen36-prod slow since 3 pm?", ADMIN)
    assert d["planner"] == "rules_fallback"
    assert d["kind"] == "plan" and d["steps"][0]["tool"] == "prom.query"
    assert d["slots"]["model"] == "rules_fallback"


def test_follow_up_uses_report_answer(make):
    answer = PlanOut(
        intent="answer",
        kind="plan",
        steps=[Step(tool="report.answer", args=[Arg(name="answer", value="MTD 1,200 + 13 days at (3,000 - 600)/31 = about 2,206"), Arg(name="sources", value="turn:-1")], targets=[Cite(kind="figure", id="turn:-1", confidence=100, reason="the cost review figures")])],
    )
    model = FakeModel([answer])
    d = make(model).decide("c4", "after doing all the above recommendations what is the expected price by the end of december", ADMIN)
    assert d["planner"] == "claude"
    assert [s["tool"] for s in d["steps"]] == ["report.answer"]
    assert d["steps"][0]["tier"] == "T0"


def test_why_degraded_also_reads_the_health_board_for_the_same_container():
    from app.decide.claude_planner import to_outcome

    name = "profile-enrichment-agent-consumer-1"
    question = f"Why is {name} degraded on sprouts-prod in the last hour?"
    cite = [Cite(kind="service", id=f"service:{name}", confidence=100, reason="named")]
    plan = PlanOut(
        intent="health",
        kind="plan",
        steps=[
            Step(tool="prom.query", args=[Arg(name="service", value=name)], targets=cite),
            Step(tool="logs.search", args=[Arg(name="service", value=name), Arg(name="container", value=name), Arg(name="question", value="what fails")], targets=cite),
        ],
    )
    steps = to_outcome(plan, question).steps
    assert [s["tool"] for s in steps] == ["obs.service_health", "prom.query", "logs.search"]
    assert {s["args"]["service"] for s in steps} == {name}
    # The console reads the time window and the environment from the person's own words.
    assert all(s["args"]["question"].startswith(question) for s in steps)
    assert [s["tool"] for s in to_outcome(plan, f"show logs for {name}").steps] == ["prom.query", "logs.search"]


def test_a_file_change_the_model_cannot_plan_is_never_guessed_by_the_rules(make):
    question = "On dgx-1 update ~/release/azure-release.sh: read the release tag from the first argument and tag latest as GOLD"
    release = PlanOut(intent="release", kind="plan", steps=[], reasoning="release")
    for n, model in enumerate((FakeModel([TimeoutError("slow")] * 4), FakeModel([release] * 4), None)):
        d = make(model).decide(f"edit-{n}", question, ADMIN)
        assert d["kind"] == "reply" and not d.get("steps")
        assert "Nothing was changed" in d["reply"]


def test_an_unsure_read_of_a_settled_service_is_not_sent_back_to_ask():
    """Asking which service is refused when the question names it. The unsure read was refused too, so no draft could pass."""
    snap = {"machines": {}, "running_services": {"service:sproutsbackend": {}, "service:sproutsbackend-consumers": {}}, "registry_services": {"service:sptsbackend": {}}, "jenkins_jobs": []}

    def read(service):
        return PlanOut(intent="metrics", kind="plan", steps=[Step(tool="prom.query", args=[Arg(name="service", value=service)], targets=[Cite(kind="service", id=f"service:{service}", confidence=70, reason="inferred")])])

    assert check_plan(read("sptsbackend"), snap, "Why is sptsbackend slow since 3 pm?") == []
    assert check_plan(read("sproutsbackend"), snap, "Why is the api slow?", chosen="sproutsbackend") == []
    assert any("70% sure" in e for e in check_plan(read("sproutsbackend"), snap, "Why is the api slow?"))
    assert any("70% sure" in e for e in check_plan(read("sproutsbackend-consumers"), snap, "Why is sptsbackend slow since 3 pm?"))


def test_a_rejected_draft_says_why(make):
    bad = _plan(machine="dgx-9", cite="machine:dgx-9")
    d = make(FakeModel([bad, bad, bad])).decide("c9", "Why is qwen36-prod slow since 3 pm?", ADMIN)
    assert d["planner"] == "rules_fallback"
    assert "did not pass the checks: step 1" in d["planner_note"] and "dgx-9" in d["planner_note"]
