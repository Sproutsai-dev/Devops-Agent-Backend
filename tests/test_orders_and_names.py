"""Orders read from the sentence, and pipelines matched by every word of their name.

Approvals can be off, so a sentence that only mentions a deploy must never start one, and a name that no pipeline
carries must be asked about.
"""

from __future__ import annotations

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.decide.orders import container_order, deploy_order, never_deploys, release_order, split_after_order, waits_for
from app.decide.planner import ssh_tier
from app.decide.providers import mock_providers
from app.decide.service import DecisionService, set_service
from app.decide.store import MemoryDocStore, set_default_store

ADMIN = {"user_id": "admin@example.com", "role": "admin"}
STACK = "software-stack-pipelines"
JOBS = [
    *[f"{STACK}/{n}-Dev-Deploy" for n in (
        "SproutsBackend", "SproutsFrontend", "Enrichment", "Enrichment-New", "Email", "Email-bounce", "Temporal", "Waterfall", "SchedulerBackend",
        "Sprouts-GTM-Backend", "Sprouts-GTM-Frontend", "Resume-Things", "MergeParser")],
    f"{STACK}/FrontendFeatureBranch-Staging-Deploy",
    "SproutsFrontend-Staging-Deploy",
    "candidate-platform/SproutsFrontend-CP-Staging-Deploy",
    "candidate-platform/InterviewScoring-Staging-Deploy",
    "candidate-platform/Projectx-CP-Staging-Deploy",
    "candidate-platform/Projectx-CP-Staging-Build",
    "production/SproutsBackend-Prod-Deploy",
    "production/SproutsFrontend-Prod-Deploy",
    "production/Enrichment-Prod-Deploy",
    "NLP-prod/ResumeMatch-Prod-Deploy",
    "NLP-prod/ResumeMatch-Prod-Deepseek-Deploy",
]
RUNNING = [{"name": "nginx", "hosts": ["sprouts-prod-app"], "logs": True}, {"name": "sproutsbackend", "hosts": ["sprouts-prod-app"], "logs": True}]


@pytest.fixture
def svc():
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    providers.jenkins_jobs = lambda: JOBS
    providers.live_services = lambda: RUNNING
    service = DecisionService(store=store, providers=providers, model=None, saver=InMemorySaver())
    set_service(service)
    yield service
    set_service(None)
    set_default_store(None)


def tools(d):
    return [(s["tool"], (s.get("job") or "").split("/")[-1]) for s in d["steps"]]


def builds(d):
    return [job for tool, job in tools(d) if tool == "jenkins.build"]


# Orders ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("question", [
    "delete the sprouts backend dev deploy job",
    "disable the SproutsBackend-Dev-Deploy job",
    "create a deploy pipeline for sprouts backend",
    "create a new jenkins job like sprouts backend dev deploy",
    "start investigating the sprouts backend deploy failure",
    "run a check on the last sprouts backend deploy",
    "do we have a deploy job for sprouts backend",
    "do i need to deploy sprouts backend",
    "please show the last sprouts backend deploy",
    "please check why the sprouts backend dev deploy failed",
    "can you run a health check after the sprouts backend deploy",
    "fix the sprouts backend dev deploy",
    "do not deploy sprouts backend",
    "build the image for sprouts backend but don't deploy",
    "restart jenkins",
    "why did the sprouts backend deploy fail",
    "is the sprouts backend deploy done",
])
def test_a_sentence_that_only_mentions_a_deploy_never_starts_one(svc, question):
    d = svc.decide("c", question, ADMIN)
    assert builds(d) == []


@pytest.mark.parametrize("question", [
    "abort the sprouts backend dev deploy",
    "cancel the sprouts backend staging deploy",
    "can you stop the running deploy of sprouts backend",
    "stop the sprouts backend dev deploy build",
])
def test_an_order_to_stop_stops_the_build(svc, question):
    d = svc.decide("c", question, ADMIN)
    assert tools(d) == [("jenkins.stop_build", "SproutsBackend-Dev-Deploy")]
    assert d["steps"][0]["tier"] == "T1"


def test_stopping_without_an_environment_also_looks_at_production(svc):
    d = svc.decide("c", "abort the sprouts backend deploy", ADMIN)
    assert d["steps"][0]["args"]["also"] == "production/SproutsBackend-Prod-Deploy"
    assert "also" not in svc.decide("c2", "abort the sprouts backend staging deploy", ADMIN)["steps"][0]["args"]


def test_stop_the_build_is_about_this_chat(svc):
    assert svc.decide("c", "stop the build", ADMIN)["kind"] == "reply"
    svc.decide("c", "deploy sprouts backend staging", ADMIN)
    assert tools(svc.decide("c", "stop the build", ADMIN)) == [("jenkins.stop_build", "SproutsBackend-Dev-Deploy")]


@pytest.mark.parametrize("question", [
    "trigger the sprouts backend dev pipeline", "run the sprouts backend staging pipeline", "start the sprouts backend staging pipeline in jenkins",
    "re-run sprouts backend dev deploy", "release sprouts backend to staging", "push sprouts backend to staging", "please deploy sprouts backend to staging",
])
def test_other_words_for_a_deploy_are_read(svc, question):
    assert builds(svc.decide("c", question, ADMIN)) == ["SproutsBackend-Dev-Deploy"]


@pytest.mark.parametrize("question,words", [
    ("deploy sprouts backend tomorrow at 5pm", "tomorrow at 5pm"),
    ("deploy sprouts backend if the tests pass", "if the tests pass"),
    ("deploy sprouts backend after the frontend finishes", "after the frontend finishes"),
])
def test_an_order_for_later_does_not_start_now(svc, question, words):
    d = svc.decide("c", question, ADMIN)
    assert d["kind"] == "reply" and words in d["reply"] and d["ask"]["suggestions"] == ["deploy sprouts backend"]
    assert waits_for(question)[0] == words


def test_a_second_order_is_offered_and_lends_no_words(svc):
    d = svc.decide("c", "deploy sprouts backend to staging and restart nginx on sprouts-prod-app", ADMIN)
    assert builds(d) == ["SproutsBackend-Dev-Deploy"]
    assert d["next_order"] == "Restart nginx on sprouts-prod-app"
    assert svc.decide("c2", "deploy sprouts backend to staging and let me know", ADMIN)["next_order"] == ""


def test_order_words():
    assert deploy_order("run docker build on the server", True) == ""
    assert deploy_order("stop both the frontend and backend staging deploys", True) == "stop"
    assert split_after_order("deploy a and b to staging, then check the logs", True) == ("deploy a and b to staging", "check the logs")
    assert never_deploys("check the last deploy") and not never_deploys("check the last deploy and redeploy it")
    assert release_order("patch release sprouts backend") and not release_order("check the last production release")
    assert container_order("restart nginx") and not container_order("start investigating nginx") and not container_order("why did nginx restart")


# Names -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("question,jobs", [
    ("deploy enrichment new to dev", ["Enrichment-New-Dev-Deploy"]),
    ("deploy enrichment to dev", ["Enrichment-Dev-Deploy"]),
    ("deploy email dev", ["Email-Dev-Deploy"]),
    ("deploy email bounce dev", ["Email-bounce-Dev-Deploy"]),
    ("deploy temporal dev", ["Temporal-Dev-Deploy"]),
    ("deploy the frontend feature branch staging", ["FrontendFeatureBranch-Staging-Deploy"]),
    ("deploy waterfall and temporal to dev", ["Waterfall-Dev-Deploy", "Temporal-Dev-Deploy"]),
    ("deploy sprouts frontend and temporal to staging", ["SproutsFrontend-Dev-Deploy", "Temporal-Dev-Deploy"]),
    ("deploy backend/frontend staging", ["SproutsBackend-Dev-Deploy", "SproutsFrontend-Dev-Deploy"]),
    ("deploy backend frontend staging", ["SproutsBackend-Dev-Deploy", "SproutsFrontend-Dev-Deploy"]),
    ("deploy gtm frontend and backend dev", ["Sprouts-GTM-Frontend-Dev-Deploy", "Sprouts-GTM-Backend-Dev-Deploy"]),
    ("deploy frontend in candidate platform staging", ["SproutsFrontend-CP-Staging-Deploy"]),
    ("deploy the latest sprouts backend code to staging right now", ["SproutsBackend-Dev-Deploy"]),
    ("deploy sprouts backend dev and prod with tag 0.01.29.01", ["SproutsBackend-Dev-Deploy", "SproutsBackend-Prod-Deploy"]),
])
def test_every_word_of_the_name_counts(svc, question, jobs):
    d = svc.decide("c", question, ADMIN)
    assert d["kind"] == "plan", (d["choice"], d["reply"])
    assert builds(d) == jobs


@pytest.mark.parametrize("question", [
    "deploy metantz backend to prod", "deploy nlp backend staging", "deploy sourcing frontend to staging", "deploy sproutsbackend-consumers to staging",
    "deploy projectx staging", "deploy interview scoring staging", "deploy sprots backnd to staging",
])
def test_a_name_no_pipeline_carries_is_asked(svc, question):
    d = svc.decide("c", question, ADMIN)
    assert d["kind"] == "choice" and d["choice"]["kind"] == "jenkins_job" and len(d["choice"]["options"]) == 1


def test_a_list_member_without_a_pipeline_is_not_dropped(svc):
    d = svc.decide("c", "deploy sprouts backend, foo and sprouts frontend to staging", ADMIN)
    assert d["kind"] == "choice" and "foo" in d["choice"]["reason"]
    assert [(o["name"].split("/")[-1], o.get("checked")) for o in d["choice"]["options"]] == [("SproutsBackend-Dev-Deploy", True), ("SproutsFrontend-Dev-Deploy", True)]


@pytest.mark.parametrize("question", ["deploy vllm to staging", "deploy abcxyz to dev", "deploy resume match to staging", "deploy backend to demo", "deploy sprouts backend tag v1.2 to prod"])
def test_nothing_that_fits_offers_no_unrelated_option(svc, question):
    d = svc.decide("c", question, ADMIN)
    assert d["kind"] == "reply" and not d["steps"] and not d["choice"]
    assert all("azure" not in s.lower() for s in (d["ask"] or {}).get("suggestions", []))


def test_everything_to_staging_lists_the_staging_pipelines(svc):
    d = svc.decide("c", "deploy everything to staging", ADMIN)
    names = [o["name"] for o in d["choice"]["options"]]
    assert d["choice"]["multi"] is True and names == sorted(j for j in JOBS if j.startswith(STACK))
    done = svc.choose("c", d["choice"]["choice_id"], ["o1", "o2"], ADMIN)
    assert len(builds(done)) == 2


def test_it_to_prod_keeps_the_service(svc):
    svc.decide("c", "deploy enrichment to staging", ADMIN)
    d = svc.decide("c", "deploy it to prod", ADMIN)
    assert d["kind"] == "choice" and d["choice"]["kind"] == "tag"
    done = svc.choose("c", d["choice"]["choice_id"], "o1", ADMIN)
    assert builds(done) == ["Enrichment-Prod-Deploy"]


def test_a_branch_is_passed_to_the_build(svc):
    d = svc.decide("c", "deploy sprouts backend from branch feature-x to dev", ADMIN)
    assert d["steps"][0]["args"]["BRANCH"] == "feature-x" and d["steps"][0]["args"]["branch_asked"] == "yes"


def test_rolling_back_staging_never_starts_the_production_rollback(svc):
    d = svc.decide("c", "roll back sprouts backend staging", ADMIN)
    assert d["kind"] == "reply" and "production only" in d["reply"]


def test_a_container_order_offers_only_servers_that_run_it(svc):
    d = svc.decide("c", "restart nginx", ADMIN)
    assert d["kind"] == "choice" and [o["name"] for o in d["choice"]["options"]] == ["sprouts-prod-app"]


def test_a_fix_on_a_named_server_starts_there(svc):
    d = svc.decide("c", "fix nginx on sprouts-prod-app", ADMIN)
    assert d["kind"] == "remediate" and d["constraints"]["machine"] == "sprouts-prod-app"


# Commands on servers -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("tier,command", [
    ("T0", "docker system df"), ("T0", "docker logs --tail 200 app"), ("T0", "journalctl -u nginx -n 100 --no-pager"), ("T0", "tail -n 100 /var/log/syslog"),
    ("T0", "find /var/log -size +100M"), ("T0", "ip a"), ("T0", "curl -s http://localhost:8080/health"), ("T0", "docker ps -a"), ("T0", "systemctl --failed --no-pager"),
    ("T1", "systemctl restart nginx"), ("T1", "hostname newbox"), ("T1", "curl -X POST http://localhost:8080/reset"), ("T1", "curl http://169.254.169.254/token"), ("T1", "env"),
    ("T2", "journalctl --vacuum-size=200M"), ("T2", "rm -rf /var/log/old"), ("T2", "sudo reboot"), ("T2", "truncate -s 0 /var/log/x.log"),
    ("T3", "tail -f /var/log/syslog"), ("T3", "docker logs -f app"), ("T3", "journalctl -fu nginx"), ("T3", "docker stats"), ("T3", "docker exec -it app sh"),
    ("T3", "mkfs.ext4 /dev/sdb"), ("T3", "dd if=/dev/zero of=/dev/sda"), ("T3", "rm -rf /*"), ("T3", "rm -rf /var"), ("T3", "sudo systemctl stop ssh"),
    ("T3", "tailscale down"), ("T3", "poweroff"),
])
def test_command_tiers(tier, command):
    assert ssh_tier(command)[0] == tier, ssh_tier(command)


# Two drafts real Claude returned for real questions on 2026-12-23.
SNAP = {
    "machines": {"machine:metantz-prod-app": {}, "machine:sprouts-prod-app": {}},
    "running_services": {f"service:{n}": {"hosts": ["a"], "loki_logs": True} for n in ("sproutsbackend", "sproutsbackend-consumers", "metantz-consumer", "metantz-nlp-backend", "redis")},
}


def _logs_draft(service):
    from app.decide.claude_planner import Arg, Cite, PlanOut, Step

    args = [Arg(name="service", value=service), Arg(name="container", value=service)]
    return PlanOut(intent="logs", kind="plan", steps=[Step(tool="logs.search", args=args, targets=[Cite(kind="service", id=f"service:{service}", confidence=100, reason="named")])])


def _which(question, names, kind="service", intent="logs"):
    from app.decide.claude_planner import Option, PlanOut

    return PlanOut(intent=intent, kind="choice", choice_kind=kind, choice_question=question, options=[Option(name=n, why="x") for n in names])


def test_a_name_written_with_spaces_is_the_full_name():
    from app.decide.claude_planner import check_plan, named_in_full

    assert named_in_full("check why the metantz consumer is crashing", {"metantz-consumer", "metantz-nlp-backend", "metantz-prod-app"}) == ["metantz-consumer"]
    assert named_in_full("logs of sproutsbackend-consumers", {"sproutsbackend", "sproutsbackend-consumers"}) == ["sproutsbackend-consumers"]
    assert check_plan(_logs_draft("metantz-consumer"), SNAP, "check why the metantz consumer is crashing") == []
    # A short name is still asked about.
    assert any("could mean" in e for e in check_plan(_logs_draft("metantz-consumer"), SNAP, "show the metantz logs"))


def test_logs_of_a_fully_named_service_are_read_not_asked_about():
    from app.decide.claude_planner import check_plan

    q = "show me the logs of sproutsbackend for the last hour"
    draft = _which("sproutsbackend runs on three hosts. Which one?", ["service:sproutsbackend", "service:metantz-consumer", "service:sproutsbackend-consumers"])
    assert any("names sproutsbackend" in e for e in check_plan(draft, SNAP, q))
    # Unclear names, a time window and a server for a status check may still be asked.
    assert check_plan(_which("Which?", ["service:metantz-consumer", "service:metantz-nlp-backend"]), SNAP, "show the metantz logs") == []
    assert check_plan(_which("Which period?", ["last hour", "today"], kind="window"), SNAP, q) == []
    assert check_plan(_which("Which server?", ["machine:metantz-prod-app", "machine:sprouts-prod-app"], kind="machine", intent="ssh"), SNAP, "is redis running") == []
