"""Claude decides every question; keyword rules only guard writes. Explain-only questions never run anything.
Stored knowledge (sources, code, pipelines) is saved, redacted, and retrieved for the question."""

from __future__ import annotations

import pytest

from app.decide.claude_planner import Arg, Cite, PlanOut, Step
from app.decide.explain import asks_to_run, explain_only
from app.decide.knowledge import chunk, redact, refresh, retrieve, save_chunks, sources_summary
from app.decide.pipeline_pick import PipelinePick
from app.decide.store import MemoryDocStore

from tests.test_claude_planner import ADMIN, FakeModel, make  # noqa: F401  (fixture)

USER_QUESTION = "explain the flow for the single service full release and production release flow but dont trigger anything"


def _reply(text="answer", intent="explain"):
    return PlanOut(intent=intent, kind="reply", reply=text, reasoning="answered from the excerpts")


def _build():
    return PlanOut(
        intent="containers",
        kind="plan",
        steps=[
            Step(
                tool="vm.containers",
                args=[Arg(name="machine", value="dgx-1"), Arg(name="action", value="restart"), Arg(name="targets", value="qwen36-prod")],
                targets=[Cite(kind="machine", id="machine:dgx-1", confidence=100, reason="x")],
            )
        ],
    )


@pytest.mark.parametrize(
    "q,explain,run",
    [
        (USER_QUESTION, True, False),
        ("how does the patch release work", True, False),
        ("what is the difference between blue green and canary deployments", True, False),
        ("do not restart anything, just tell me what a restart does", True, False),
        ("deploy sproutsbackend to staging", False, True),
        ("restart redis on sprouts-prod", False, True),
        ("run the full production release", False, True),
        ("show errors for agentic-analytics in the last 30 minutes", False, False),
    ],
)
def test_explain_and_run_detection(q, explain, run):
    assert explain_only(q) is explain
    assert asks_to_run(q) is run


def test_users_question_goes_to_claude_and_is_answered(make):
    model = FakeModel([_reply("1. Build the release branch ... 2. Promote to GOLD ...")])
    d = make(model).decide("k1", USER_QUESTION, ADMIN)
    assert len(model.calls) == 1, "Claude must be asked; the rules fast path used to take this question"
    assert d["planner"] == "claude"
    assert d["kind"] == "reply" and "GOLD" in d["reply"]
    assert d["explain_only"] is True
    assert "could not find a service" not in d["reply"]


def test_explain_only_refuses_any_write_even_if_drafted(make):
    model = FakeModel([_build(), _build()])
    d = make(model).decide("k2", USER_QUESTION, ADMIN)
    assert "person asked only for an explanation" in model.calls[1][-1].content
    assert d["kind"] == "reply" and not d["steps"]
    assert d["reply"].startswith("Nothing was run")


def test_model_down_explain_only_never_runs_the_release(make):
    model = FakeModel([TimeoutError("slow")])
    d = make(model).decide("k3", USER_QUESTION, ADMIN)
    assert d["kind"] == "reply" and d["reply"].startswith("Nothing was run")
    assert all(s.get("tier", "T0") == "T0" for s in d["steps"] or [])


def test_question_naming_no_known_service_is_still_answered(make):
    model = FakeModel([_reply("Kubernetes liveness probes restart a container when ...")])
    d = make(model).decide("k4", "what does a liveness probe do and should our services use one?", ADMIN)
    assert d["planner"] == "claude" and d["kind"] == "reply"


def test_explicit_deploy_keeps_the_fast_path(make):
    model = FakeModel([PipelinePick(decision="pick", jobs=["software-stack-pipelines/SproutsFrontend-Dev-Deploy"], confidence=99, reason="its name")])
    d = make(model).decide("k5", "deploy sprouts frontend to staging", ADMIN)
    assert d["planner"] == "fast_path"  # Claude only picks the pipeline; it does not plan the order
    assert "You choose the Jenkins pipeline" in str(model.calls[0][0].content)


def test_release_question_without_run_verb_is_claudes(make):
    model = FakeModel([_reply("A full production release ...")])
    d = make(model).decide("k6", "what happens in a full production release?", ADMIN)
    assert len(model.calls) == 1 and d["kind"] == "reply"


def test_excerpts_reach_the_model(make):
    store = MemoryDocStore()
    save_chunks("code:scripts/gold_single.sh", "code", "scripts/gold_single.sh", "Promotes one digest to GOLD only. docker tag ... :GOLD", store)
    model = FakeModel([_reply("It promotes to GOLD.")])
    svc = make(model)
    svc._store = store
    from app.decide import knowledge

    knowledge._INDEX.clear()
    svc.decide("k7", "explain how gold promotion works", ADMIN)
    system = model.calls[0][0].content
    assert "gold_single.sh" in system and "Promotes one digest" in system


def test_redaction_and_chunking():
    text = "password=hunter2secret token: abcdefghijkl\n-----BEGIN RSA PRIVATE KEY-----\nAAA\n-----END RSA PRIVATE KEY-----"
    clean = redact(text)
    assert "hunter2" not in clean and "abcdefghijkl" not in clean and "AAA" not in clean
    parts = chunk("para\n\n" * 2000, size=500)
    assert parts and all(len(p) <= 500 for p in parts)


def test_refresh_persists_sources_and_pipelines():
    from app.decide.providers import mock_providers
    from app.registry.schema import load_registry

    store = MemoryDocStore()
    xml = "<flow-definition><description>Prod deploy</description><definition><script>stage('Deploy') { sh 'helm upgrade' }</script></definition></flow-definition>"
    counts = refresh(mock_providers(), load_registry(), store, read_jenkins=lambda job: xml)
    summary = sources_summary(store)
    assert summary["jenkins_jobs"]["count"] > 0 and summary["service_registry"]["count"] > 0
    assert counts["code_chunks"] > 0
    from app.decide import knowledge

    knowledge._INDEX.clear()
    hits = retrieve("prod deploy pipeline helm upgrade", store=store)
    assert hits and any("helm upgrade" in h["text"] for h in hits)


def test_failed_source_keeps_last_good_copy():
    from app.decide.knowledge import load_source, save_source

    store = MemoryDocStore()
    save_source("azure_groups", [{"name": "rg1"}], "", store)
    save_source("azure_groups", [], "HTTPError", store)
    row = load_source("azure_groups", store)
    assert row["items"] == [{"name": "rg1"}] and row["error"] == "HTTPError"


def test_order_naming_no_known_service_goes_to_claude_not_a_dead_end(make):
    from app.decide.slots import SlotModel

    slots = SlotModel(intent="deploy", env="staging", service="")
    model = FakeModel([slots, _reply("There is no kafka service or Jenkins job here. The nearest ...")])
    d = make(model).decide("k20", "deploy kafka to staging", ADMIN)
    assert d["planner"] == "claude" and d["kind"] == "reply"
    assert "could not find a service" not in d["reply"]


def test_claude_reads_a_jenkins_release_order_and_the_rules_build_it(make):
    order = PlanOut(intent="deploy", kind="plan", steps=[], reasoning="an order to deploy one service")
    model = FakeModel([order])
    d = make(model).decide("k21", "get sprouts frontend out to staging please", ADMIN)
    assert d["planner"] == "claude+rules"
    assert d["kind"] in {"plan", "delegate", "choice", "reply"}
    assert not (d["kind"] == "reply" and "could not find a service" in d["reply"])


def test_claude_cannot_turn_a_check_into_a_deploy(make):
    order = PlanOut(intent="deploy", kind="plan", steps=[], reasoning="deploy")
    for n, question in enumerate(["check why the sprouts backend dev deploy failed", "delete the sprouts backend dev deploy job", "disable the sprouts backend deploy pipeline"]):
        d = make(FakeModel([order, order, order])).decide(f"k3{n}", question, ADMIN)
        assert not d["steps"] and d["kind"] == "reply", (question, d["kind"])


def test_a_repair_order_goes_to_the_repair_loop(make):
    d = make(FakeModel([])).decide("k40", "debug the sprouts backend on sprouts-prod-app and fix it", ADMIN)
    assert d["kind"] == "remediate" and d["constraints"]["machine"] == "sprouts-prod-app"
    # A change to a file is planned as that change, by Claude.
    d = make(FakeModel([_reply("ok")])).decide("k41", "fix the typo in /etc/nginx/nginx.conf on sprouts-prod-app", ADMIN)
    assert d["kind"] == "reply"


def test_an_explanation_never_becomes_a_jenkins_order(make):
    order = PlanOut(intent="release", kind="plan", steps=[], reasoning="release")
    model = FakeModel([order, _reply("A release ... nothing was run."), _reply("A release ... nothing was run.")])
    d = make(model).decide("k22", "how would a release of email work? dont run it", ADMIN)
    assert d["kind"] == "reply" and d["planner"] != "claude+rules"
