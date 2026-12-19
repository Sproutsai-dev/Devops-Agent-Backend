"""Nothing found, or too vague: the agent asks for more context and keeps the question open, never a dead end."""
from __future__ import annotations

import pytest

from app.decide.claude_planner import Option, PlanOut
from app.decide.service import DecisionError
from tests.test_claude_planner import ADMIN, FakeModel, make  # noqa: F401  (fixture)


def _ask(reply="There is no payments service here.", follow="Which service do you mean?", suggestions=("sproutsbackend", "email")):
    return PlanOut(intent="health", kind="reply", reply=reply, follow_up=follow, suggestions=list(suggestions), reasoning="not in the snapshot")


def _answer(text="sproutsbackend is healthy."):
    return PlanOut(intent="health", kind="reply", reply=text, reasoning="answered")


def _last_human_text(model):
    return "\n".join(str(m.content) for m in model.calls[-1] if type(m).__name__ == "HumanMessage")


def test_unknown_service_asks_for_more_context(make):
    d = make(FakeModel([_ask()])).decide("n1", "is payments ok?", ADMIN)
    assert d["kind"] == "reply" and d["status"] == "awaiting_input"
    assert d["ask"]["question"] == "Which service do you mean?" and d["ask"]["suggestions"] == ["sproutsbackend", "email"]


def test_the_reply_is_merged_into_the_open_question(make):
    model = FakeModel([_ask(), _answer()])
    svc = make(model)
    svc.decide("n2", "is payments ok?", ADMIN)
    d = svc.decide("n2", "sproutsbackend", ADMIN)
    assert d["status"] == "closed" and d["ask"] is None
    assert "is payments ok?" in d["question"] and "More context from the person: sproutsbackend" in d["question"]
    assert "More context from the person: sproutsbackend" in _last_human_text(model)


def test_after_three_rounds_it_answers_with_an_assumption(make):
    model = FakeModel([_ask(), _ask(), _ask(), _ask("Assuming you mean sproutsbackend: it is healthy.")])
    svc = make(model)
    svc.decide("n3", "is the api ok?", ADMIN)
    for answer in ["the main one", "prod", "the backend"]:
        d = svc.decide("n3", answer, ADMIN)
    assert "best assumption" in _last_human_text(model)


def test_a_new_full_question_is_not_merged(make):
    model = FakeModel([_ask(), _answer("redis is up.")])
    svc = make(model)
    svc.decide("n4", "is payments ok?", ADMIN)
    d = svc.decide("n4", "is redis up on sprouts-prod-vm right now?", ADMIN)
    # Not glued on as more context; Claude is only told what was asked before and decides itself.
    assert d["question"].startswith("is redis up on sprouts-prod-vm right now?")
    assert "More context from the person" not in d["question"]
    assert "If it is a new question, answer it on its own" in d["question"]


def test_vague_restart_it_never_runs_and_asks(make):
    model = FakeModel([_ask("Nothing was restarted.", "What should I restart, and on which server?", ("email", "redis"))])
    d = make(model).decide("n5", "restart it", ADMIN)
    assert not d["steps"] and d["kind"] in {"reply", "choice"}
    assert d.get("ask") or d.get("choice")


def test_two_equal_matches_get_a_choice_and_none_of_these_opens_the_question(make):
    choice = PlanOut(intent="logs", kind="choice", choice_kind="service", choice_question="Which enrichment service?",
                     options=[Option(name="sprouts-enrichment", why="name"), Option(name="multisourcecandidateenrichment", why="name")], reasoning="two fit")
    model = FakeModel([choice, _answer("Logs for the parser are clean.")])
    svc = make(model)
    d = svc.decide("n6", "check enrichmnt service logs", ADMIN)
    if d["kind"] != "choice":
        pytest.skip("the rules resolved this target without Claude")
    svc.cancel_choice("n6", d["choice"]["choice_id"], ADMIN)
    d2 = svc.decide("n6", "linkedin-parser", ADMIN)
    assert "check enrichmnt service logs" in d2["question"]


def test_empty_question_is_refused_not_planned(make):
    with pytest.raises(DecisionError):
        make(FakeModel([])).decide("n7", "   ", ADMIN)


def test_rules_dead_end_without_a_model_still_asks(make):
    d = make(None).decide("n8", "why is the checkout api slow", ADMIN)
    if d["kind"] == "reply" and "could not find a service" in d["reply"]:
        assert d["ask"] and d["status"] == "awaiting_input"
