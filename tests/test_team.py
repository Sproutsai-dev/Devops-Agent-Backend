"""The agent team: the orchestrator assigns, research agents read, the build agent writes one change, the review agent
checks it before a person sees it, and the loop ends only when the goal is checked. Nothing here reaches a real system."""

from __future__ import annotations

import threading
import time

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.agentic import team
from app.agentic.team import review_plan
from app.decide.claude_planner import Arg, Cite, PlanOut, Step, check_plan
from app.decide.gates import GateError, register
from app.decide.providers import mock_providers, set_providers
from app.decide.remediation import Remediations, set_remediations
from app.decide.service import DecisionService, set_service
from app.decide.snapshot import set_console_inventory
from app.decide.store import MemoryDocStore, set_default_store
from scripted_model import TeamModel
from test_agentic import ADMIN, D1, MEMBER, Console, failure

HOST = "sprouts-prod-app"
RESTART = {"tool": "vm.containers", "args": {"machine": HOST, "action": "restart", "targets": "sptsbackend", "service": "sptsbackend"}, "confidence": 95, "why": "it exited"}
BUILD = {"next": "build", "build": "restart sptsbackend", "cause": "the container exited", "confidence": 95, "plan": [{"agent": "build", "task": "restart it", "status": "doing"}]}
MET = {"next": "goal_met", "cause": "it answers again", "confidence": 95, "summary": "sptsbackend answers again."}
OK = {"verdict": "approve", "confidence": 96, "summary": "Right container, small change."}
YES = {"met": True, "summary": "Health is ok."}


@pytest.fixture()
def store(monkeypatch):
    monkeypatch.setenv("AGENT_TEAM", "on")
    monkeypatch.setenv("AGENT_WATCH_INTERVAL_SECONDS", "0")
    db = MemoryDocStore()
    set_default_store(db)
    yield db
    set_default_store(None)
    set_remediations(None)


def loop(store, model, console=None):
    fixes = Remediations(store=store, executor=console or Console(store), model=model, saver=InMemorySaver(), background=False, sleep=lambda s: None)
    set_remediations(fixes)
    return fixes


def fix(fixes, who=ADMIN, **constraints):
    return fixes.start("c1", {"id": "D1", "constraints": {"failure": failure(), "service": "sptsbackend", **constraints}}, who)


def agents(doc):
    return [(line["agent"], line["kind"]) for line in doc["team"]]


# The loop ----------------------------------------------------------------------------------------------------------


def test_the_whole_team_works_until_the_goal_is_checked(store):
    console = Console(store)
    model = TeamModel(
        orchestrator=[
            {"next": "research", "research": ["Why did it exit?", "Is the disk full?"], "reason": "The cause is not proven.", "plan": [{"agent": "research", "task": "find the cause", "status": "doing"}, {"agent": "build", "task": "fix it"}]},
            BUILD,
            MET,
        ],
        research=[
            {"reads": [{"tool": "vm.ssh", "args": {"machine": HOST, "command": "docker logs --tail 50 sptsbackend"}}]},
            {"reads": [{"tool": "vm.ssh", "args": {"machine": HOST, "command": "df -h"}}]},
            {"findings": "It was killed for memory.", "confidence": 90},
            {"findings": "The disk is fine.", "confidence": 95},
        ],
        build=[{"cause": "killed", "change": RESTART}],
        review=[OK],
        goal=[YES],
    )
    fixes = loop(store, model, console)
    doc = fix(fixes)
    # A person sees the change only after the review agent did, with its verdict.
    assert doc["status"] == "awaiting_approval" and console.writes() == []
    assert agents(doc) == [("orchestrator", "assign"), ("research", "report"), ("research", "report"), ("orchestrator", "assign"), ("build", "change"), ("review", "approve")]
    assert doc["peer"]["verdict"] == "approve" and doc["plan"]
    # Every agent works from what the others found.
    assert "killed for memory" in model.asked("build")[0] and "killed for memory" in model.asked("review")[0]
    doc = fixes.answer(doc["id"], True, ADMIN)
    assert doc["status"] == "fixed" and [w["tool"] for w in console.writes()] == ["vm.containers"]
    # A change that worked is not the end: the orchestrator claims the goal and the review agent checks it.
    assert [r["outcome"] for r in doc["rounds"]] == ["change_worked", "fixed"]
    assert agents(doc)[-2:] == [("orchestrator", "assign"), ("review", "approve")]
    assert "answers again" in doc["stop_reason"]


def test_research_agents_work_at_the_same_time():
    together = threading.Barrier(3, timeout=5)

    class Model:
        def with_structured_output(self, schema):
            class Runner:
                def invoke(self, messages):
                    together.wait()  # passes only when all three are asking at once
                    return schema(findings="x", confidence=90)

            return Runner()

    assert [r["findings"] for r in team.Team(Model()).research("case", ["a", "b", "c", "d"], lambda item: {})] == ["x"] * 3


def test_the_review_agents_objection_goes_back_to_the_build_agent(store):
    wrong = {**RESTART, "args": {**RESTART["args"], "targets": "sptsfrontend"}}
    model = TeamModel(orchestrator=[BUILD], build=[{"change": wrong}, {"change": RESTART}], review=[{"verdict": "revise", "confidence": 90, "concerns": ["The container is sptsbackend, not sptsfrontend."]}, OK])
    doc = fix(loop(store, model))
    assert doc["status"] == "awaiting_approval"
    assert [s["args"]["targets"] for s in doc["pending_steps"]] == ["sptsbackend"]
    assert "not sptsfrontend" in model.asked("build")[1]


def test_a_rejected_change_is_planned_again_and_a_third_objection_stops(store):
    no = {"verdict": "reject", "confidence": 90, "concerns": ["Nothing shows this container is the cause."]}
    console = Console(store)
    model = TeamModel(orchestrator=[BUILD] * 3, build=[{"change": RESTART}] * 3, review=[no] * 3)
    doc = fix(loop(store, model, console))
    assert doc["status"] == "stopped" and "refused the change 3 times" in doc["stop_reason"]
    assert "Nothing shows this container" in model.asked("orchestrator")[1] and console.writes() == []


def test_agents_that_do_not_agree_on_a_detail_leave_it_to_a_person(store):
    again = {"verdict": "revise", "confidence": 95, "concerns": ["Stop the worker first."]}
    model = TeamModel(orchestrator=[BUILD], build=[{"change": RESTART}] * 3, review=[again] * 3)
    fixes = loop(store, model)
    doc = fix(fixes)
    assert doc["status"] == "needs_review" and "Stop the worker first" in doc["review"]["items"][0]["reason"]
    with pytest.raises(Exception):
        fixes.answer(doc["id"], True, ADMIN)


@pytest.mark.parametrize("answer", [RuntimeError("down"), {"verdict": "approve", "confidence": 60, "summary": "Not sure it is this one."}])
def test_a_silent_or_unsure_review_agent_is_never_an_approval(store, monkeypatch, answer):
    # Even where an admin's own changes run at once.
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    console = Console(store)
    doc = fix(loop(store, TeamModel(orchestrator=[BUILD], build=[{"change": RESTART}], review=[answer, answer]), console))
    assert doc["status"] == "needs_review" and console.writes() == []


def test_the_review_agent_cannot_lift_the_gates(store):
    """Its approval replaces nobody's: refused commands stay refused and an uncertain change still goes to a person."""
    console = Console(store)
    delete = {"tool": "vm.ssh", "args": {"machine": HOST, "command": "rm -rf /var/lib/docker"}, "confidence": 100}
    doc = fix(loop(store, TeamModel(orchestrator=[BUILD, BUILD], build=[{"change": delete}] * 2, review=[OK] * 2), console))
    assert doc["status"] == "stopped" and "refused" in doc["stop_reason"] and console.writes() == []
    doc = fix(loop(store, TeamModel(orchestrator=[BUILD], build=[{"change": {**RESTART, "confidence": 70}}], review=[{**OK, "confidence": 100}]), console))
    assert doc["status"] == "needs_review" and doc["review"]["items"][0]["confidence"] == 70


def test_agents_can_only_read(store):
    console = Console(store)
    asks = [{"tool": "vm.ssh", "args": {"machine": HOST, "command": "docker restart sptsbackend"}}, {"tool": "vm.containers", "args": RESTART["args"]}, {"tool": "aws.call", "args": {"service": "ec2", "operation": "stop_instances"}}, {"tool": "acr.delete", "args": {}}]
    model = TeamModel(orchestrator=[{"next": "research", "research": ["try it"]}, {"next": "stop", "stop_reason": "x"}], research=[{"reads": asks}, {"findings": "refused", "confidence": 50}])
    fix(loop(store, model, console))
    assert model.asked("research")[1].count("[refused:") == 4
    assert console.writes() == [] and not any(s["args"].get("command") == "docker restart sptsbackend" for s, _ in console.calls)


def test_a_goal_that_is_not_met_goes_on(store):
    model = TeamModel(orchestrator=[MET, BUILD], build=[{"change": RESTART}], review=[OK], goal=[{"met": False, "gap": "The health endpoint still says degraded."}])
    doc = fix(loop(store, model))
    assert doc["status"] == "awaiting_approval" and doc["round"] == 2
    assert "still says degraded" in model.asked("orchestrator")[1]


def test_a_persons_correction_is_planned_again(store):
    unsure = {**RESTART, "confidence": 60, "unsure": "Which container?"}
    model = TeamModel(orchestrator=[BUILD, BUILD], build=[{"change": unsure}, {"change": RESTART}], review=[OK, OK])
    fixes = loop(store, model)
    doc = fix(fixes, MEMBER)
    doc = fixes.review(doc["id"], "change", MEMBER, "restart only the backend")
    assert doc["status"] == "awaiting_approval" and "restart only the backend" in model.asked("orchestrator")[1]


def test_waiting_for_a_person_does_not_use_up_the_time(store):
    model = TeamModel(orchestrator=[BUILD, MET], build=[{"change": RESTART}], review=[OK], goal=[YES])
    fixes = loop(store, model)
    doc = fix(fixes)
    now = time.time
    time.time = lambda: now() + 3 * 3600
    try:
        doc = fixes.answer(doc["id"], True, ADMIN)
    finally:
        time.time = now
    assert doc["status"] == "fixed"


def test_without_an_orchestrator_a_person_takes_over(store):
    doc = fix(loop(store, TeamModel(orchestrator=[RuntimeError("x")] * 2)))
    assert doc["status"] == "stopped" and "did not answer" in doc["stop_reason"]


def test_each_deploy_of_a_goal_is_watched_on_its_own(store):
    deploy = lambda name: {"tool": "jenkins.build", "job": f"production/{name}", "args": {"service": name, "digest": D1, "repo": name, "pinned_tag": "GOLD"}, "confidence": 95}  # noqa: E731
    jobs = [{"change": deploy("api")}, {"change": deploy("web")}]
    model = TeamModel(orchestrator=[BUILD, BUILD, MET], build=jobs, review=[OK, OK], goal=[YES])
    fixes = loop(store, model, Console(store, errors=[2]))
    import app.agentic.loop as module

    known, module._known = module._known, lambda: (set(), [])
    try:
        doc = fix(fixes)
        doc = fixes.answer(doc["id"], True, ADMIN)
        assert doc["status"] == "awaiting_approval" and doc["watch"]["service"] == "api"
        first = len(doc["watch"]["samples"])
        doc = fixes.answer(doc["id"], True, ADMIN)
    finally:
        module._known = known
    assert doc["status"] == "fixed" and doc["watch"]["service"] == "web" and len(doc["watch"]["samples"]) == first


# Chat plans ----------------------------------------------------------------------------------------------------------


@pytest.fixture()
def chat(monkeypatch):
    monkeypatch.setenv("AGENT_PLAN_REVIEW", "on")
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    set_providers(providers)
    set_console_inventory({"machines": [{"id": "dgx-1", "env": "prod", "role": "dgx", "configured": True, "key": "not_needed"}], "servers": []})

    def build(model):
        svc = DecisionService(store=store, providers=providers, model=model, saver=InMemorySaver())
        set_service(svc)
        return svc

    yield build
    set_default_store(None)
    set_providers(None)
    set_service(None)
    set_console_inventory(None)


def ssh(command):
    return PlanOut(intent="operate", kind="plan", reasoning="x", steps=[Step(tool="vm.ssh", args=[Arg(name="machine", value="dgx-1"), Arg(name="command", value=command)], targets=[Cite(kind="machine", id="machine:dgx-1", confidence=100, reason="named")])])


ASK = "restart the nginx unit on dgx-1 with systemctl"
AGREE = {"verdict": "approve", "confidence": 97, "summary": "Right server and unit."}
OBJECT = {"verdict": "revise", "confidence": 90, "concerns": [{"step": 1, "problem": "Reload instead of restart."}]}


def test_a_chat_change_is_reviewed_before_it_is_shown(chat):
    d = chat(TeamModel(PlanOut=[ssh("systemctl restart nginx")], plan_review=[AGREE])).decide("t1", ASK, ADMIN)
    assert d["status"] == "planned" and d["peer_review"]["verdict"] == "approve"
    assert register("R-t1", d, MEMBER)["state"] == "awaiting_approval"


def test_an_objection_is_planned_again_once(chat):
    model = TeamModel(PlanOut=[ssh("systemctl restart nginx"), ssh("systemctl reload nginx")], plan_review=[OBJECT, AGREE])
    d = chat(model).decide("t2", ASK, ADMIN)
    assert d["status"] == "planned" and d["steps"][0]["args"]["command"] == "systemctl reload nginx" and d["peer_review"]["replanned"]
    assert "Reload instead of restart" in model.asked("PlanOut")[1]


def test_a_standing_objection_goes_to_a_person_first(chat):
    svc = chat(TeamModel(PlanOut=[ssh("systemctl restart nginx")] * 2, plan_review=[OBJECT] * 2))
    d = svc.decide("t3", ASK, ADMIN)
    assert d["status"] == "needs_review" and d["confidence"] < 90 and "Reload instead" in d["review"][0]["reason"]
    with pytest.raises(GateError):
        register("R-t3", d, ADMIN)
    assert svc.review(d["id"], ADMIN, "confirm")["status"] == "planned"


def test_a_plan_goes_on_when_the_review_agent_does_not_answer_and_says_so(chat):
    d = chat(TeamModel(PlanOut=[ssh("systemctl restart nginx")], plan_review=[RuntimeError("x")] * 2)).decide("t4", ASK, ADMIN)
    assert d["status"] == "planned" and d["peer_review"]["status"] == "unavailable"


def test_a_direct_deploy_is_reviewed_without_a_planner_call(chat):
    model = TeamModel(plan_review=[AGREE])
    svc = chat(model)
    d = svc.decide("t5", "deploy sprouts backend prod", ADMIN)
    assert d["kind"] == "choice" and {who for who, _ in model.prompts} == {"PipelinePick"}
    model.prompts.clear()
    d = svc.choose("t5", d["choice"]["choice_id"], "o1", ADMIN)
    assert d["kind"] == "plan" and d["peer_review"]["verdict"] == "approve"
    assert [who for who, _ in model.prompts if who != "PipelinePick"] == ["plan_review"]


def test_reads_are_not_reviewed(chat):
    model = TeamModel(PlanOut=[ssh("df -h")])
    d = chat(model).decide("t6", "check disk on dgx-1", ADMIN)
    assert d["kind"] == "plan" and d["peer_review"] == {} and len(model.prompts) == 1


def test_an_objection_without_a_real_step_is_about_the_plan(monkeypatch):
    monkeypatch.setenv("AGENT_PLAN_REVIEW", "on")
    model = TeamModel(plan_review=[{"verdict": "revise", "confidence": 99, "concerns": [{"step": 9, "problem": "x"}]}])
    got = review_plan(model, "q", [{"id": 1, "tool": "vm.ssh", "tier": "T1", "args": {}}])
    assert not team.passed(got, 90)
    assert team.review_rows(got, [{"id": 1, "tool": "vm.ssh"}], 90) == [{"step": None, "tool": "", "confidence": 89, "reason": "Review agent: x"}]


# Goals ---------------------------------------------------------------------------------------------------------------


def goal(cite="machine:dgx-1", kind="machine"):
    return PlanOut(intent="operate", kind="goal", reasoning="an outcome", goal_targets=[Cite(kind=kind, id=cite, confidence=100, reason="named")])


def test_a_goal_starts_the_team_and_always_waits_for_an_admin(chat, monkeypatch):
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    monkeypatch.setenv("AGENT_TEAM", "on")
    svc = chat(TeamModel(PlanOut=[goal()]))
    d = svc.decide("g1", "make sure nginx on dgx-1 stays healthy", ADMIN)
    assert d["kind"] == "remediate" and d["constraints"]["must_approve"] and d["constraints"]["machine"] == "dgx-1"
    restart = {**RESTART, "args": {"machine": "dgx-1", "action": "restart", "targets": "nginx"}}
    console = Console(svc.store)
    doc = loop(svc.store, TeamModel(orchestrator=[BUILD], build=[{"change": restart}], review=[OK]), console).start("g1", d, ADMIN)
    assert doc["title"].startswith("Goal: make sure nginx") and doc["status"] == "awaiting_approval" and console.writes() == []


def test_a_question_is_never_a_goal():
    snap = {"machines": {"machine:dgx-1": {}}, "running_services": {}, "registry_services": {}, "jenkins_jobs": []}
    assert check_plan(goal(), snap, "make sure nginx on dgx-1 stays up") == []
    assert check_plan(goal(), snap, "why is nginx down on dgx-1") != []
    assert check_plan(goal(), snap, "make sure nginx on dgx-1 stays up", explain=True) != []
    assert check_plan(goal("machine:nope"), snap, "make sure nginx stays up") != []
