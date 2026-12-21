"""Learning from past conversations: signals on each answered question, recall for the next similar question,
choice-memory hygiene, the feedback API and the accuracy stats. Nothing here reaches a real system."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.agentic import chat_learning as cl
from app.decide import memory
from app.decide.claude_planner import PlanOut
from app.decide.gates import close_gate, decide_gate, register
from app.decide.store import MemoryDocStore

from tests.test_claude_planner import ADMIN, FakeModel, make  # noqa: F401  (fixture)

MEMBER = {"user_id": "member-1", "role": "member", "email": "member@example.com"}


def _reply(text="answer", intent="explain"):
    return PlanOut(intent=intent, kind="reply", reply=text, reasoning="answered")


def _decision(store, did, question, chat="c1", kind="reply", **extra):
    doc = {"chat_id": chat, "question": question, "kind": kind, "intent": extra.pop("intent", "logs"), "requested_by": "member-1", "reply": extra.pop("reply", "ok"), **extra}
    saved = store.put("decisions", did, doc)
    cl.observe_decision(store, saved)
    return saved


# Pure helpers ---------------------------------------------------------------------------------------------------


def test_clean_question_drops_wrappers_files_and_secrets():
    raw = (
        "why is gtm slow password=hunter2secret\nAttached file: notes.txt\nlots of file text"
        "\n\n(Earlier in this chat you asked the person 'which server?' about their question 'x'. If this ...)"
    )
    clean = cl.clean_question(raw)
    assert "hunter2secret" not in clean and "Attached" not in clean and "Earlier in this chat" not in clean
    assert clean.startswith("why is gtm slow")
    assert cl.clean_question("restart it\n\nMore context from the person: on dgx-1") == "restart it | more context: on dgx-1"


@pytest.mark.parametrize(
    "text,signal",
    [
        ("no, I meant the staging server", "correction"),
        ("that's wrong, use gtm-backend", "correction"),
        ("wrong service", "correction"),
        ("thanks!", "thanked"),
        ("perfect", "thanked"),
        ("show the error logs for sprouts backend please", "rephrased"),
        ("what is the azure cost this month", None),
    ],
)
def test_followup_signal(text, signal):
    store = MemoryDocStore()
    prev = cl.observe_decision(store, store.put("decisions", "D-1", {"chat_id": "c", "question": "show error logs for sprouts backend", "kind": "reply", "reply": "here"}))
    assert cl.followup_signal(prev, text) == signal


def test_followup_not_judged_after_a_question_back_a_choice_a_busy_model_or_a_long_gap():
    store = MemoryDocStore()
    base = {"chat_id": "c", "question": "show error logs for sprouts backend", "reply": "x"}
    asked = cl.observe_decision(store, store.put("decisions", "D-1", {**base, "kind": "reply", "ask": {"question": "which server?"}}))
    choice = cl.observe_decision(store, store.put("decisions", "D-2", {**base, "kind": "choice"}))
    busy = cl.observe_decision(store, store.put("decisions", "D-3", {**base, "kind": "reply", "planner_note": "the planning model did not answer (Timeout)"}))
    plain = cl.observe_decision(store, store.put("decisions", "D-4", {**base, "kind": "reply"}))
    for prev in (asked, choice, busy):
        assert cl.followup_signal(prev, "no, the other one") is None
    later = datetime.now(timezone.utc) + timedelta(minutes=30)
    assert cl.followup_signal(plain, "no, the other one", now=later) is None


# Signals and score ----------------------------------------------------------------------------------------------


def test_explicit_vote_is_one_per_person_and_last_wins():
    store = MemoryDocStore()
    _decision(store, "D-1", "show logs")
    cl.feedback(store, "D-1", "up", "u1")
    cl.feedback(store, "D-1", "up", "u1")
    row = cl.feedback(store, "D-1", "down", "u1", note="wrong container")
    assert [s["type"] for s in row["signals"]] == ["thumbs_down"]
    assert row["verdict"] == "bad"
    row = cl.feedback(store, "D-1", "up", "u2")
    assert row["score"] == pytest.approx(0.0, abs=0.01) and row["verdict"] == "unknown"
    with pytest.raises(ValueError):
        cl.feedback(store, "D-1", "meh", "u1")


def test_run_end_replaces_the_earlier_end_and_unknown_signals_are_ignored():
    store = MemoryDocStore()
    _decision(store, "D-1", "deploy gtm", kind="plan")
    cl.add_signal(store, "D-1", "run_failed")
    row = cl.add_signal(store, "D-1", "run_aborted")
    assert [s["type"] for s in row["signals"]] == ["run_aborted"]
    assert cl.add_signal(store, "D-1", "made_up") is None
    assert cl.add_signal(store, "D-missing", "thumbs_up") is None


def test_old_signals_count_less():
    store = MemoryDocStore()
    _decision(store, "D-1", "show logs")
    row = cl.add_signal(store, "D-1", "thumbs_up", by="u1")
    old = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    signals = [{**row["signals"][0], "at": old}]
    assert cl._decayed(signals) == pytest.approx(0.75, rel=0.01)  # two half-lives of 30 days


def test_a_store_error_never_raises():
    class Broken(MemoryDocStore):
        def get(self, *a, **k):
            raise RuntimeError("down")

        def find(self, *a, **k):
            raise RuntimeError("down")

    broken = Broken()
    assert cl.observe_decision(broken, {"id": "D-1", "question": "x"}) is None
    assert cl.add_signal(broken, "D-1", "thumbs_up") is None
    assert cl.observe_followup(broken, "c1", "no") is None
    assert cl.recall_for_question(broken, "show logs") == ""


def test_switch_off(monkeypatch):
    monkeypatch.setenv("AGENT_CHAT_LEARNING", "off")
    store = MemoryDocStore()
    assert cl.observe_decision(store, {"id": "D-1", "question": "x"}) is None
    assert cl.recall_for_question(store, "x") == ""


# Recall ---------------------------------------------------------------------------------------------------------


def test_recall_shows_what_went_well_and_what_people_corrected():
    store = MemoryDocStore()
    _decision(store, "D-1", "show the error logs for gtm backend", targets=None, steps=[{"tool": "logs.search"}], resolutions=[{"kind": "service", "chosen": {"name": "gtm-backend"}}])
    cl.feedback(store, "D-1", "up", "u1")
    _decision(store, "D-2", "show error logs of sprouts backend", chat="c2", steps=[{"tool": "vm.ssh"}])
    cl.feedback(store, "D-2", "down", "u1", note="use Loki logs, not a shell on the VM")
    _decision(store, "D-3", "what is the azure cost this month", chat="c3")
    cl.feedback(store, "D-3", "up", "u1")
    text = cl.recall_for_question(store, "find error logs for the gtm backend")
    assert "went well" in text and "gtm-backend" in text and "logs.search" in text
    assert "Corrections from people" in text and "use Loki logs" in text
    assert "azure cost" not in text  # not similar
    assert "snapshot win" in text


def test_recall_is_empty_without_signals():
    store = MemoryDocStore()
    _decision(store, "D-1", "show the error logs for gtm backend")
    assert cl.recall_for_question(store, "show the error logs for gtm backend") == ""


def test_vocabulary_from_choice_memory_net_of_rejections():
    store = MemoryDocStore()
    for _ in range(2):
        memory.record(store, "service", "restart the sprouts api", "sptsbackend")
    assert any("sptsbackend" in line for line in cl.vocabulary(store, "restart sprouts api on prod"))
    for _ in range(2):
        memory.reject(store, "service", "restart the sprouts api", ["sptsbackend"])
    assert cl.vocabulary(store, "restart sprouts api on prod") == []


def test_choice_memory_ignores_the_console_wrapper_words():
    store = MemoryDocStore()
    wrapped = "check gtm\n\n(Earlier in this chat you asked the person 'which one?' about their question 'x'. If this message answers that, answer it.)"
    memory.record(store, "service", wrapped, "gtm-backend")
    words = store.get("choice_memory", "service:gtm-backend")["words"]
    assert set(words) == {"check", "gtm"}
    memory.record(store, "service", "check gtm", "gtm-backend")
    assert store.get("choice_memory", "service:gtm-backend")["picks"] == 2


def test_rejection_cancels_the_choice_bonus():
    store = MemoryDocStore()
    memory.record(store, "jenkins_job", "deploy gtm prod", "GTM-Prod-Deploy")
    assert memory.bonus(store, "jenkins_job", "deploy gtm prod", "GTM-Prod-Deploy") > 0
    memory.reject(store, "jenkins_job", "deploy gtm prod", ["GTM-Prod-Deploy"])
    assert memory.bonus(store, "jenkins_job", "deploy gtm prod", "GTM-Prod-Deploy") == 0


# Wired into the decision service ----------------------------------------------------------------------------------


def test_decisions_are_recorded_and_a_correction_marks_the_previous_answer(make):
    model = FakeModel([_reply("logs of sprouts backend"), _reply("logs of gtm")])
    svc = make(model)
    d1 = svc.decide("k1", "show the error logs for the backend", ADMIN)
    row = svc.store.get("turn_outcomes", d1["id"])
    assert row and row["question"] == "show the error logs for the backend" and row["kind"] == "reply"
    svc.decide("k1", "no, I meant gtm backend", ADMIN)
    row = svc.store.get("turn_outcomes", d1["id"])
    assert [s["type"] for s in row["signals"]] == ["correction"]
    assert "gtm backend" in row["signals"][0]["note"]


def test_the_next_similar_question_is_planned_with_past_chats(make):
    model = FakeModel([_reply("first"), _reply("second")])
    svc = make(model)
    d1 = svc.decide("k1", "show the error logs for gtm backend", ADMIN)
    svc.feedback(d1["id"], ADMIN, "down", "read Loki for gtm-backend, not the VM")
    svc.decide("k2", "find error logs for gtm backend", ADMIN)
    system = model.calls[-1][0].content
    assert "Learned from earlier runs and chats" in system
    assert "read Loki for gtm-backend" in system


def test_feedback_permissions_and_cache(make):
    model = FakeModel([_reply("x")])
    svc = make(model)
    d = svc.decide("k1", "explain how the patch release works", ADMIN)
    with pytest.raises(Exception) as err:
        svc.feedback(d["id"], MEMBER, "up")
    assert getattr(err.value, "status", 0) == 403
    svc.__dict__.setdefault("_answers", {})["k"] = (0, None)
    out = svc.feedback(d["id"], ADMIN, "down", "missing the GOLD step")
    assert out["verdict"] == "bad" and svc.__dict__["_answers"] == {}
    with pytest.raises(Exception) as err:
        svc.feedback("D-nope", ADMIN, "up")
    assert getattr(err.value, "status", 0) == 404


def test_choice_pick_and_none_of_these_are_signals(make):
    svc = make(None)
    d = svc.decide("k1", "deploy sprouts backend prod", ADMIN)
    assert d["kind"] == "choice"
    svc.cancel_choice("k1", d["choice"]["choice_id"], ADMIN)
    row = svc.store.get("turn_outcomes", d["id"])
    assert [s["type"] for s in row["signals"]] == ["choice_rejected"]
    d = svc.decide("k2", "deploy sprouts backend prod", ADMIN)
    svc.choose("k2", d["choice"]["choice_id"], d["choice"]["options"][0]["id"], ADMIN)
    row = svc.store.get("turn_outcomes", d["id"])
    assert "choice_picked" in [s["type"] for s in row["signals"]]


def test_run_end_and_rejection_reach_the_question(make):
    svc = make(None)
    d = svc.decide("k1", "deploy sprouts backend to staging", ADMIN)
    assert d["kind"] == "plan"
    register("R-1", d, ADMIN, svc.store)
    close_gate("R-1", "succeeded", svc.store)
    assert svc.store.get("turn_outcomes", d["id"])["verdict"] == "good"
    d2 = svc.decide("k2", "deploy sprouts backend prod 0.01.28.06", MEMBER)
    register("R-2", d2, MEMBER, svc.store)
    decide_gate("R-2", "reject", ADMIN, svc.store)
    assert "approval_rejected" in [s["type"] for s in svc.store.get("turn_outcomes", d2["id"])["signals"]]


def test_stats_and_attention():
    store = MemoryDocStore()
    _decision(store, "D-1", "show logs a")
    cl.feedback(store, "D-1", "up", "u1")
    _decision(store, "D-2", "show logs b", chat="c2")
    cl.feedback(store, "D-2", "down", "u1", note="wrong")
    _decision(store, "D-3", "show logs c", chat="c3")
    out = cl.stats(store, days=7)
    assert out["questions"] == 3 and out["good"] == 1 and out["bad"] == 1 and out["accuracy"] == 50.0
    assert out["daily"][-1]["unjudged"] == 1 and out["accuracy_last_7_days"] == 50.0
    attention = cl.needs_attention(store)
    assert [row["id"] for row in attention] == ["D-2"] and attention[0]["notes"]


# API ------------------------------------------------------------------------------------------------------------


def test_feedback_and_learning_routes(make, monkeypatch):
    monkeypatch.delenv("OPS_INTERNAL_TOKEN", raising=False)
    from app.main import app

    svc = make(FakeModel([_reply("hello")]))
    d = svc.decide("k1", "explain blue green deployments", ADMIN)
    client = TestClient(app)
    admin = {"x-ops-user": "admin-1", "x-ops-role": "admin"}
    member = {"x-ops-user": "member-9", "x-ops-role": "member"}
    r = client.post(f"/api/v1/internal/decisions/{d['id']}/feedback", json={"rating": "up"}, headers=admin)
    assert r.status_code == 200 and r.json()["verdict"] == "good", r.text
    assert client.post(f"/api/v1/internal/decisions/{d['id']}/feedback", json={"rating": "sideways"}, headers=admin).status_code == 422
    assert client.post(f"/api/v1/internal/decisions/{d['id']}/feedback", json={"rating": "down"}, headers=member).status_code == 403
    stats = client.get("/api/v1/internal/learning/stats", headers=admin).json()
    assert stats["good"] == 1
    assert client.get("/api/v1/internal/learning/attention", headers=member).status_code == 403
    assert client.get("/api/v1/internal/learning/attention", headers=admin).status_code == 200
    r = client.post("/api/v1/internal/learning/recall", json={"question": "explain blue green deployment"}, headers=admin)
    assert r.status_code == 200 and d["id"] in r.json()["good"]


def test_a_generic_word_does_not_pull_unrelated_incident_lessons():
    from app.agentic import learning

    store = MemoryDocStore()
    learning.record(store, {"kind": "build", "system": "jenkins", "job": "GTM-Prod-Deploy"}, [{"tool": "jenkins.build", "ok": False, "error": "exit 1"}], "failed")
    assert learning.lessons_for_question(store, "what is jenkins and how do builds work") == ""
    assert "GTM-Prod-Deploy" in learning.lessons_for_question(store, "why did gtm-prod-deploy fail on jenkins")
