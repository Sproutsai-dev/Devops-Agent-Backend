"""Which pipelines a deploy order runs: the exact one, every one it names, and the right namespace."""

from __future__ import annotations

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.decide.providers import job_paths, mock_providers
from app.decide.service import DecisionError, DecisionService, set_service
from app.decide.store import MemoryDocStore, set_default_store

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}
STACK = "software-stack-pipelines"
BACK, FRONT = f"{STACK}/SproutsBackend-Dev-Deploy", f"{STACK}/SproutsFrontend-Dev-Deploy"
# As Jenkins answers: a job of a view is also listed at the root. The frontend's Staging-Deploy sits in no view.
ROOT = [
    "SproutsBackend-Dev-Deploy", "SproutsFrontend-Dev-Deploy", "SproutsFrontend-Staging-Deploy", "SproutsBackend-Staging-Deploy",
    "Enrichment-Dev-Deploy", "Enrichment-New-Dev-Deploy", "FrontendFeatureBranch-Staging-Deploy", "Temporal-Dev-Deploy",
    "Sprouts-GTM-Backend-Dev-Deploy", "Sprouts-GTM-Frontend-Dev-Deploy", "InterviewScoring-Staging-Deploy", "FraudDetectionCV-CP-Staging-Deploy",
]
JENKINS = {
    "jobs": [
        *[{"name": name, "_class": "hudson.model.FreeStyleProject"} for name in ROOT],
        {"name": "production", "_class": "com.cloudbees.hudson.plugins.folder.Folder", "jobs": [
            {"name": name, "_class": "job"} for name in ("SproutsBackend-Prod-Deploy", "SproutsFrontend-Prod-Deploy", "Sprouts-GTM-Backend-Prod-Deploy")]},
    ],
    "views": [
        {"name": "all", "jobs": [{"name": name} for name in ROOT]},
        {"name": "Everyone", "jobs": [{"name": "SproutsBackend-Dev-Deploy"}]},
        {"name": STACK, "jobs": [{"name": n} for n in ROOT if ("Dev-Deploy" in n or "FeatureBranch" in n)]},
        {"name": "Platforms", "jobs": [], "views": [{"name": "candidate-platform", "jobs": [{"name": "InterviewScoring-Staging-Deploy"}, {"name": "FraudDetectionCV-CP-Staging-Deploy"}]}]},
    ],
}


@pytest.fixture()
def svc():
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    paths = job_paths(JENKINS)
    providers.jenkins_jobs = lambda: paths
    service = DecisionService(store=store, providers=providers, model=None, saver=InMemorySaver())
    assert service.providers.jobs().items == paths
    set_service(service)
    yield service
    set_service(None)
    set_default_store(None)


def builds(decision):
    return [s["job"] for s in decision["steps"] if s["tool"] == "jenkins.build"]


def test_each_jenkins_job_is_listed_once():
    paths = job_paths(JENKINS)
    leaves = [p.split("/")[-1] for p in paths]
    assert len(leaves) == len(set(leaves))
    assert BACK in paths and "SproutsBackend-Dev-Deploy" not in paths
    assert "SproutsFrontend-Staging-Deploy" in paths  # in no view: its plain name stays
    assert "candidate-platform/InterviewScoring-Staging-Deploy" in paths  # a view inside a view
    assert "production/SproutsBackend-Prod-Deploy" in paths


@pytest.mark.parametrize(
    "question,jobs",
    [
        # The three questions from the report.
        ("deploy sprouts backend dev deploy from jenkins", [BACK]),
        ("deploy both sprouts frontend dev deploy and sprouts backend dev deploy pipelines in jenkins", [FRONT, BACK]),
        ("deploy both sprouts frontend and sprouts backend staging pipelines", [FRONT, BACK]),
        # Staging means software-stack.
        ("deploy sprouts frontend staging", [FRONT]),
        ("deploy sprouts frontend staging deploy from jenkins", [FRONT]),
        ("deploy sprouts frontend to staging in software stack", [FRONT]),
        # Another namespace only when it is named, also misspelt, and for every service of the list.
        ("deploy sprouts frontend staging in candidate platform", ["SproutsFrontend-Staging-Deploy"]),
        ("deploy both sprouts frontend and sprouts backend staging in candiadte platfrom name space", ["SproutsFrontend-Staging-Deploy", "SproutsBackend-Staging-Deploy"]),
        ("deploy sprouts frontend staging and sprouts backend staging in candidate platform", ["SproutsFrontend-Staging-Deploy", "SproutsBackend-Staging-Deploy"]),
        ("deploy sprouts frontend cp staging and sprouts backend software stack staging", ["SproutsFrontend-Staging-Deploy", BACK]),
        # The name as Jenkins spells it always wins.
        ("deploy SproutsFrontend-Staging-Deploy", ["SproutsFrontend-Staging-Deploy"]),
        ("deploy SproutsFrontend-Dev-Deploy and SproutsBackend-Dev-Deploy", [FRONT, BACK]),
        # Other ways to list services.
        ("deploy sprouts frontend and backend staging", [FRONT, BACK]),
        ("deploy sprouts backend, sprouts frontend and temporal dev deploy", [BACK, FRONT, f"{STACK}/Temporal-Dev-Deploy"]),
        ("deploy gtm frontend and backend dev", [f"{STACK}/Sprouts-GTM-Frontend-Dev-Deploy", f"{STACK}/Sprouts-GTM-Backend-Dev-Deploy"]),
        ("deploy enrichment new dev deploy and sprouts backend dev deploy", [f"{STACK}/Enrichment-New-Dev-Deploy", BACK]),
        ("deploy sprouts backend dev, not sprouts frontend", [BACK]),
        ("deploy frauddetection cv to staging", ["candidate-platform/FraudDetectionCV-CP-Staging-Deploy"]),
    ],
)
def test_the_named_pipelines_run_without_a_question(svc, question, jobs):
    d = svc.decide("c", question, ADMIN)
    assert d["kind"] == "plan", (d["choice"], d["reply"])
    assert builds(d) == jobs
    assert d["confidence"] == 100


def test_every_deployed_service_is_checked_after_the_builds(svc):
    d = svc.decide("c", "deploy both sprouts frontend and sprouts backend staging pipelines", ADMIN)
    assert [(s["tool"], s["args"]["service"]) for s in d["steps"]] == [
        ("jenkins.build", "sprouts-frontend"), ("jenkins.build", "sptsbackend"), ("obs.verify_release", "sprouts-frontend"), ("obs.verify_release", "sptsbackend"),
    ]
    again = svc.decide("c", "deploy it again", ADMIN)
    assert builds(again) == [FRONT, BACK]


def test_each_service_keeps_its_own_environment_and_tag(svc):
    d = svc.decide("c", "deploy the staging sprouts frontend and the prod sprouts backend 0.01.28.06", ADMIN)
    assert builds(d) == [FRONT, "production/SproutsBackend-Prod-Deploy"]
    d = svc.decide("c2", "deploy sprouts backend prod 0.01.28.06 and sprouts frontend prod 0.01.29.01", ADMIN)
    assert [(s["job"], s["args"]["TAG"]) for s in d["steps"] if s["tool"] == "jenkins.build"] == [
        ("production/SproutsBackend-Prod-Deploy", "0.01.28.06"), ("production/SproutsFrontend-Prod-Deploy", "0.01.29.01"),
    ]


def test_two_production_services_ask_for_a_tag_each(svc):
    d = svc.decide("c", "deploy sprouts backend and sprouts frontend prod", ADMIN)
    tags = []
    while d["kind"] == "choice":
        assert d["choice"]["kind"] == "tag" and not d["choice"].get("multi")
        tags.append(d["choice"]["question"])
        d = svc.choose("c", d["choice"]["choice_id"], f"o{len(tags)}", ADMIN)
    assert tags == ["Which image tag should be deployed for sptsbackend?", "Which image tag should be deployed for sprouts-frontend?"]
    assert len({s["args"]["TAG"] for s in d["steps"] if s["tool"] == "jenkins.build"}) == 2


def test_candidate_platform_is_never_picked_unasked(svc):
    svc.providers.cache = type(svc.providers.cache)()
    svc.providers.jenkins_jobs = lambda: ["candidate-platform/SproutsFrontend-Staging-Deploy", "production/SproutsFrontend-Prod-Deploy"]
    d = svc.decide("c", "deploy sprouts frontend staging", ADMIN)
    assert d["kind"] == "choice" and "candidate platform" in d["choice"]["reason"]


def test_several_options_are_submitted_together(svc):
    d = svc.decide("c", "deploy sprouts frontend and gtm staging", ADMIN)
    assert d["kind"] == "choice" and d["choice"]["multi"] is True
    options = {o["name"]: o for o in d["choice"]["options"]}
    gtm = [f"{STACK}/Sprouts-GTM-Backend-Dev-Deploy", f"{STACK}/Sprouts-GTM-Frontend-Dev-Deploy"]
    assert options[FRONT]["checked"] is True
    assert set(options) == {FRONT, *gtm}
    with pytest.raises(DecisionError):
        svc.choose("c", d["choice"]["choice_id"], [], ADMIN)
    with pytest.raises(DecisionError):
        svc.choose("c", d["choice"]["choice_id"], ["o1", "o99"], ADMIN)
    done = svc.choose("c", d["choice"]["choice_id"], [options[FRONT]["id"], options[gtm[0]]["id"]], ADMIN)
    assert done["kind"] == "plan" and builds(done) == [FRONT, gtm[0]]
    assert [s["args"]["service"] for s in done["steps"] if s["tool"] == "obs.verify_release"] == ["sprouts-frontend", "sprouts-gtm-backend"]


def test_a_one_answer_question_refuses_several(svc):
    d = svc.decide("c", "deploy sprouts backend prod", ADMIN)
    with pytest.raises(DecisionError):
        svc.choose("c", d["choice"]["choice_id"], ["o1", "o2"], ADMIN)
    assert svc.choose("c", d["choice"]["choice_id"], ["o1"], ADMIN)["kind"] == "plan"


def test_several_containers_are_restarted_together(svc):
    d = svc.decide("c", "restart sprouts backend containers on sprouts-prod-app", ADMIN)
    assert d["kind"] == "choice" and d["choice"]["kind"] == "container" and d["choice"]["multi"] is True
    ids = [o["id"] for o in d["choice"]["options"] if not o["name"].startswith("All ")]
    done = svc.choose("c", d["choice"]["choice_id"], ids, ADMIN)
    assert done["steps"][0]["args"]["targets"] == "sproutsbackend||sproutsbackend-consumers"
