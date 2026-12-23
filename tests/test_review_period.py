"""The period a cost or usage question names, and how it reaches the azure.cost_review step."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.decide import period as period_module
from app.decide.claude_planner import Arg, PlanOut, Step, check_plan, to_outcome
from app.decide.intents import decide_intent
from app.decide.period import review_period, unclear_period
from app.decide.providers import mock_providers
from app.decide.service import DecisionService
from app.decide.store import MemoryDocStore

TODAY = date(2026, 12, 23)  # a Wednesday
ENDS = "2026-12-22"


@pytest.fixture()
def fixed_today(monkeypatch):
    monkeypatch.setattr(period_module, "_utc_today", lambda: TODAY)


@pytest.mark.parametrize(
    "question,days,start,end",
    [
        # rolling, ends yesterday
        ("azure usage for the last 7 days", 7, "2026-12-16", ENDS),
        ("past 10 days", 10, "2026-12-13", ENDS),
        ("previous 3 weeks", 21, "2026-12-02", ENDS),
        ("last 3 months", 90, "2026-09-24", ENDS),
        ("last 2 quarters", 180, "2026-06-26", ENDS),
        ("last 1 year", 365, "2025-12-23", ENDS),
        ("last 12 months", 365, "2025-12-23", ENDS),
        ("a 30-day azure usage report", 30, "2026-11-23", ENDS),
        ("usage report, 2 weeks", 14, "2026-12-09", ENDS),
        ("usage for a week", 7, "2026-12-16", ENDS),
        ("the last two weeks", 14, "2026-12-09", ENDS),
        ("over the last six months", 180, "2026-06-26", ENDS),
        ("last ninety days", 90, "2026-09-24", ENDS),
        ("last week", 7, "2026-12-16", ENDS),
        ("over the past quarter", 90, "2026-09-24", ENDS),
        ("last 24 hours", 1, ENDS, ENDS),
        ("yesterday", 1, ENDS, ENDS),
        ("today", 1, "2026-12-23", "2026-12-23"),
        # calendar
        ("last month", 30, "2026-11-01", "2026-11-30"),
        ("the previous month", 30, "2026-11-01", "2026-11-30"),
        ("last quarter", 92, "2026-07-01", "2026-09-30"),
        ("last year", 365, "2025-01-01", "2025-12-31"),
        ("this week", 2, "2026-12-21", ENDS),
        ("this month", 22, "2026-12-01", ENDS),
        ("month to date", 22, "2026-12-01", ENDS),
        ("this quarter", 83, "2026-10-01", ENDS),
        ("this year", 356, "2026-01-01", ENDS),
        ("q3 2026", 92, "2026-07-01", "2026-09-30"),
        ("in 2025", 365, "2025-01-01", "2025-12-31"),
        # named months and days
        ("October azure usage", 31, "2026-10-01", "2026-10-31"),
        ("cost in Nov 2026", 30, "2026-11-01", "2026-11-30"),
        ("cost report for January", 31, "2026-01-01", "2026-01-31"),
        ("usage in december", 22, "2026-12-01", ENDS),
        ("usage in may", 31, "2026-05-01", "2026-05-31"),
        ("March 2026 usage", 31, "2026-03-01", "2026-03-31"),
        ("cost on 5 November", 1, "2026-11-05", "2026-11-05"),
        ("cost on 15/11/2026", 1, "2026-11-15", "2026-11-15"),
        # ranges
        ("from 1 Nov to 15 Nov", 15, "2026-11-01", "2026-11-15"),
        ("2026-11-01 to 2026-11-15", 15, "2026-11-01", "2026-11-15"),
        ("between October and November", 61, "2026-10-01", "2026-11-30"),
        ("between 1 and 15 November", 15, "2026-11-01", "2026-11-15"),
        ("Nov 1-15, 2026", 15, "2026-11-01", "2026-11-15"),
        ("from November to January", 92, "2025-11-01", "2026-01-31"),
        ("from 20 Dec to 31 Dec", 3, "2026-12-20", ENDS),
        ("from 1 Nov till today", 53, "2026-11-01", "2026-12-23"),
        # since
        ("since 1 November", 52, "2026-11-01", ENDS),
        ("since October", 83, "2026-10-01", ENDS),
        ("since last month", 52, "2026-11-01", ENDS),
        ("since 10 days ago", 10, "2026-12-13", ENDS),
        ("cost in 2026-11", 30, "2026-11-01", "2026-11-30"),
        ("cost in 11/2026", 30, "2026-11-01", "2026-11-30"),
        ("since Monday", 2, "2026-12-21", ENDS),
        ("since Wednesday", 7, "2026-12-16", ENDS),
        ("last Friday", 1, "2026-12-18", "2026-12-18"),
        ("from Monday to Friday", 5, "2026-12-14", "2026-12-18"),
        ("last weekend", 2, "2026-12-19", "2026-12-20"),
        ("3 days ago", 1, "2026-12-20", "2026-12-20"),
        ("2 weeks ago", 1, "2026-12-09", "2026-12-09"),
        ("since 3 days ago", 3, "2026-12-20", ENDS),
        ("from 10 days ago to 5 days ago", 6, "2026-12-13", "2026-12-18"),
        ("cost on 25/11/2026", 1, "2026-11-25", "2026-11-25"),
        ("cost on 11/25/2026", 1, "2026-11-25", "2026-11-25"),
        ("cost on 2026/11/25", 1, "2026-11-25", "2026-11-25"),
        ("cost on 05/05/2026", 1, "2026-05-05", "2026-05-05"),
        ("25/11/2026 to 05/12/2026", 11, "2026-11-25", "2026-12-05"),
        ("cost in H1 2026", 181, "2026-01-01", "2026-06-30"),
        ("the first half of 2026", 181, "2026-01-01", "2026-06-30"),
        ("since the start of November", 52, "2026-11-01", ENDS),
        ("first week of November", 7, "2026-11-01", "2026-11-07"),
        ("last 5 days of November", 5, "2026-11-26", "2026-11-30"),
        ("last 3 hours", 1, "2026-12-23", "2026-12-23"),
        # the tied period wins
        ("90 days usage, and move blobs older than 30 days", 90, "2026-09-24", ENDS),
        ("move blobs older than 30 days, usage of the last 60 days", 60, "2026-10-24", ENDS),
        ("30 days retention, report for 45 days", 45, "2026-11-08", ENDS),
        ("today give me a report of the last 14 days", 14, "2026-12-09", ENDS),
        ("October cost and an estimate for the next 30 days", 31, "2026-10-01", "2026-10-31"),
    ],
)
def test_named_periods(question, days, start, end):
    found = review_period(question, TODAY)
    assert found and (found["days"], found["from"], found["to"]) == (days, start, end)


@pytest.mark.parametrize(
    "question",
    [
        "", "how can we reduce our azure bill", "how much can we save a month", "cost per month", "monthly azure cost", "how much do we spend a week",
        "next 30 days", "forecast for January", "forecast the bill for the next 3 months", "cost by the end of december",
        "from 1 Jan 2027 to 31 Jan 2027", "January 2027", "from 15 Nov to 1 Nov", "2026-11-15 to 2026-11-01",
        "may I see the azure cost", "this may reduce the cost", "we march on with the report", "delete blobs older than 30 days",
        "buy a one-year reservation", "cost of sprouts-dec-vm", "cost of Standard_D4s_v3", "last 0 days",
    ],
)
def test_not_a_period(question):
    assert review_period(question, TODAY) is None


@pytest.mark.parametrize("day,weekend", [(date(2026, 12, 19), "2026-12-12"), (date(2026, 12, 20), "2026-12-12"), (date(2026, 12, 21), "2026-12-19")])
def test_last_weekend_is_one_that_is_over(day, weekend):
    assert review_period("last weekend", day)["from"] == weekend


UNCLEAR = [
    ("05/11/2026", "Did you mean 5 November 2026 or 11 May 2026?", ["5 November 2026", "11 May 2026"]),
    ("05/11/26", "Did you mean 5 November 2026 or 11 May 2026?", ["5 November 2026", "11 May 2026"]),
    ("01/11/2026 to 05/11/2026", "Did you mean 1 to 5 November 2026 or 11 January to 11 May 2026?", ["1 to 5 November 2026", "11 January to 11 May 2026"]),
    ("15 Nov to 1 Nov", "Did you mean 1 to 15 November 2026?", ["1 to 15 November 2026"]),
    ("2026-11-15 to 2026-11-01", "Did you mean 1 to 15 November 2026?", ["1 to 15 November 2026"]),
    ("1 Jan 2027 to 31 Jan 2027", "Did you mean 1 to 31 January 2026, or another past period?", ["1 to 31 January 2026", "the last 30 days"]),
    ("January 2027", "Did you mean 1 to 31 January 2026, or another past period?", ["1 to 31 January 2026", "the last 30 days"]),
    *[(w, "Which days should the report cover? For example 1 to 15 November 2026.", []) for w in ("early November", "the end of November", "05/11", "this Friday", "the last 5 working days", "fiscal year 2026")],
    ("31 November", "Which days should the report cover? For example 1 to 15 November 2026.", []),
]


@pytest.mark.parametrize("written,question,suggestions", UNCLEAR)
def test_an_unclear_period_is_asked_about_and_every_suggestion_answers_it(written, question, suggestions):
    asked = f"azure cost report for {written}"
    found = unclear_period(asked, TODAY)
    assert (found["question"], found["suggestions"]) == (question, suggestions)
    assert written.removeprefix("the ") in found["reply"] and review_period(asked, TODAY) is None
    for answer in suggestions:
        merged = f"{asked}\n\nMore context from the person: {answer}"
        assert unclear_period(merged, TODAY) is None and review_period(merged, TODAY) == review_period(answer, TODAY) != None  # noqa: E711


@pytest.mark.parametrize("question", ["forecast for January", "January 2027 forecast", "estimate the azure cost for January 2027", "next 30 days", "what will azure cost by the end of december", "how can we reduce our azure bill", "contract ends 1 Feb 2027"])
def test_a_forecast_is_not_asked_about(question):
    assert unclear_period(question, TODAY) is None and review_period(question, TODAY) is None


def test_the_dates_of_an_earlier_question_are_not_read_as_new():
    note = "is redis up?\n\n(Earlier in this chat you asked the person 'which' about their question 'cost on 05/11/2026'."
    assert unclear_period(note, TODAY) is None and review_period(note, TODAY) is None


def test_labels_and_the_one_year_limit():
    assert review_period("last 7 days", TODAY)["label"] == "the last 7 days"
    assert review_period("last month", TODAY)["label"] == "1 to 30 November 2026"
    assert review_period("last quarter", TODAY)["label"] == "1 July to 30 September 2026"
    long = review_period("last 2 years", TODAY)
    assert long["days"] == 365 and "about one year" in long["note"]
    assert review_period("last 200 days", TODAY)["note"] == ""


def test_a_period_that_began_today_ends_today():
    assert review_period("this month", date(2026, 12, 1))["to"] == "2026-12-01"
    assert review_period("this week", date(2026, 12, 21))["to"] == "2026-12-21"
    leap = review_period("last year", date(2025, 3, 1))
    assert (leap["days"], leap["note"]) == (366, "")


def test_today_is_the_utc_day():
    end = datetime.now(timezone.utc).date() - timedelta(days=1)
    assert review_period("last 7 days")["to"] == end.isoformat()


def _rules(question: str) -> dict:
    service = DecisionService(store=MemoryDocStore(), providers=mock_providers(), model=None, saver=InMemorySaver())
    return service.decide("rp-1", question, {"user_id": "admin-1", "role": "admin", "email": "a@example.com"})


@pytest.mark.parametrize(
    "question,args",
    [
        ("azure usage and cost report for the last 7 days", {"days": "7", "pdf": "yes"}),
        ("azure usage and cost report for last month", {"days": "30", "from": "2026-11-01", "to": "2026-11-30", "pdf": "yes"}),
        ("azure cost report from 1 Nov to 15 Nov", {"days": "15", "from": "2026-11-01", "to": "2026-11-15", "pdf": "yes"}),
        ("azure usage today, as a report", {"days": "1", "from": "2026-12-23", "to": "2026-12-23", "pdf": "yes"}),
        ("azure usage and cost report", {"days": "90", "pdf": "yes"}),
    ],
)
def test_the_period_reaches_the_step(fixed_today, question, args):
    d = _rules(question)
    assert [s["tool"] for s in d["steps"]] == ["azure.cost_review"]
    assert {k: v for k, v in d["steps"][0]["args"].items() if not k.startswith("_")} == args


def _claude(question: str, **drafted: str) -> dict:
    plan = PlanOut(intent="cost_review", kind="plan", steps=[Step(tool="azure.cost_review", args=[Arg(name=k.rstrip("_"), value=v) for k, v in drafted.items()])])
    assert check_plan(plan, {"machines": {}, "running_services": {}, "registry_services": {}, "jenkins_jobs": []}, question) == []
    return to_outcome(plan, question).steps[0]["args"]


def test_claude_draft_never_changes_a_named_period(fixed_today):
    assert _claude("azure cost for the last 7 days", days="90") == {"days": "7"}
    assert _claude("azure cost for the last 7 days", days="30", from_="2026-11-01", to="2026-11-30") == {"days": "7"}
    assert _claude("azure report for October", days="90", group="Prod") == {"group": "Prod", "days": "31", "from": "2026-10-01", "to": "2026-10-31"}


def test_claude_draft_from_the_chat_is_kept_when_it_is_valid(fixed_today):
    november = {"days": "30", "from": "2026-11-01", "to": "2026-11-30"}
    assert _claude("the same report for that month", from_="2026-11-01", to="2026-11-30") == november
    assert _claude("the same report for that month", days="90", from_="2026-11-01", to="2026-11-30") == november
    assert _claude("the same again", days="14") == {"days": "14"}
    for bad in ({}, {"days": "soon"}, {"days": "0"}, {"from_": "2027-01-01", "to": "2027-01-31"}, {"from_": "2026-11-30", "to": "2026-11-01"}, {"from_": "2026-11-01"}):
        assert _claude("give me the report", **bad) == {"days": "90"}, bad


@pytest.mark.parametrize(
    "question,intent",
    [
        ("azure usage for the last 7 days", "cost_review"),
        ("azure usage this month", "cost_review"),
        ("azure usage report for last week", "cost_review"),
        ("usage of my vms and storage accounts in October", "cost_review"),
        ("estimate the azure cost from 1 Nov to 15 Nov", "cost_review"),
        ("what did azure cost in October", "cost_review"),
        ("azure cost yesterday", "cost_review"),
        ("what is the azure cost this month", "cost"),
        ("what was the azure cost in 2026-11", "cost_review"),
        ("azure usage for 05/11/2026", "cost_review"),
        ("azure cost in december", "cost"),
        ("cpu usage of sprouts-prod for the last 2 days", "metrics"),
        ("memory usage of the test vm today", "metrics"),
        ("show billing service logs yesterday", "logs"),
    ],
)
def test_which_questions_get_the_report(question, intent):
    assert decide_intent(question).intent == intent


NOV = {"days": "30", "from": "2026-11-01", "to": "2026-11-30"}


@pytest.mark.parametrize(
    "question,tool,args",
    [
        ("what was the azure cost in 2026-11", "azure.cost_review", {**NOV, "pdf": "yes"}),
        ("azure cost in november", "azure.cost_review", {**NOV, "pdf": "yes"}),
        ("azure cost since Monday", "azure.cost_review", {"days": "2", "pdf": "yes"}),
        ("azure cost for the failed builds in 11/2026", "azure.cost_review", {**NOV, "pdf": "yes"}),
        ("what is the azure cost this month", "cost.query", {"month": "2026-12"}),
        ("azure cost month to date", "cost.query", {"month": "2026-12"}),
        ("azure cost in december", "cost.query", {"month": "2026-12"}),
        ("azure cost in 2026-12", "cost.query", {"month": "2026-12"}),
        ("azure bill", "cost.query", {"month": "2026-12"}),
        ("forecast our azure bill for January", "azure.cost_review", {"days": "90", "pdf": "yes"}),
    ],
)
def test_rules_read_the_month_that_is_named(fixed_today, question, tool, args):
    # "month" is the real current month, which is not the fixed day once December 2026 is over.
    if tool == "cost.query":
        args = {"month": datetime.now(timezone.utc).strftime("%Y-%m")}
    steps = [s for s in _rules(question)["steps"] if s["tool"] in {"cost.query", "azure.cost_review"}]
    assert [s["tool"] for s in steps] == [tool]
    assert {k: v for k, v in steps[0]["args"].items() if not k.startswith("_")} == args


def _claude_tools(question: str, *tools: str) -> list[tuple[str, dict]]:
    outcome = to_outcome(PlanOut(intent="cost", kind="plan", steps=[Step(tool=t) for t in tools]), question)
    return [(s["tool"], s["args"]) for s in outcome.steps]


def test_claude_cost_query_for_another_month_becomes_one_review(fixed_today):
    asked = "what was the azure cost in 2026-11"
    assert _claude_tools(asked, "cost.query") == [("azure.cost_review", NOV)]
    assert _claude_tools(asked, "cost.query", "azure.cost_review") == [("azure.cost_review", NOV)]
    assert _claude_tools(asked, "cost.query", "azure.health", "cost.query") == [("azure.cost_review", NOV), ("azure.health", {})]
    for this in ("what is the azure cost this month", "azure cost in december", "azure cost in 12/2026", "azure bill", "next 30 days of azure cost"):
        assert _claude_tools(this, "cost.query") == [("cost.query", {})], this


@pytest.mark.parametrize("tool", ["cost.query", "azure.cost_review"])
@pytest.mark.parametrize("written,question,suggestions", UNCLEAR)
def test_claude_asks_about_an_unclear_period(fixed_today, tool, written, question, suggestions):
    outcome = to_outcome(PlanOut(intent="cost", kind="plan", steps=[Step(tool=tool, args=[Arg(name="days", value="90")])]), f"azure cost for {written}")
    assert outcome.kind == "reply" and not outcome.steps
    assert outcome.ask == {"question": question, "suggestions": suggestions}


@pytest.mark.parametrize("written,question,suggestions", UNCLEAR)
@pytest.mark.parametrize("words", ["what was the azure cost for", "azure usage report for"])
def test_rules_ask_about_an_unclear_period(fixed_today, words, written, question, suggestions):
    d = _rules(f"{words} {written}")
    assert d["kind"] == "reply" and not d["steps"] and d["status"] == "awaiting_input"
    assert d["ask"] == {"question": question, "suggestions": suggestions}


@pytest.mark.parametrize("written,question,suggestions", [row for row in UNCLEAR if row[2]])
def test_the_suggestion_continues_the_question(fixed_today, written, question, suggestions):
    for n, answer in enumerate(suggestions):
        service = DecisionService(store=MemoryDocStore(), providers=mock_providers(), model=None, saver=InMemorySaver())
        who = {"user_id": "admin-1", "role": "admin", "email": "a@example.com"}
        service.decide(f"rp-{n}", f"azure cost report for {written}", who)
        d = service.decide(f"rp-{n}", answer, who)
        assert [s["tool"] for s in d["steps"]] == ["azure.cost_review"], d["question"]
        want = review_period(answer, TODAY)
        assert d["steps"][0]["args"]["days"] == str(want["days"]) and d["steps"][0]["args"].get("from", want["from"]) == want["from"]
