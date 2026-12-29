"""A deploy by a rough name or a container name: Claude gets the similar pipelines with their scripts and settles one."""

from __future__ import annotations

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.agentic.team import PlanReview
from app.decide import pipeline_pick as pp
from app.decide.knowledge import save_chunks
from app.decide.pipeline_pick import PipelinePick
from app.decide.providers import mock_providers
from app.decide.service import DecisionService, set_service
from app.decide.store import MemoryDocStore, set_default_store

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}
STACK = "software-stack-pipelines"
BACK, FRONT, ENRICH, WATER, GTM = (f"{STACK}/{n}-Dev-Deploy" for n in ("SproutsBackend", "SproutsFrontend", "Enrichment", "Waterfall", "Sprouts-GTM-Frontend"))
CP = "candidate-platform/InterviewScoring-CP-Staging-Deploy"
PROD_BACK = "production/SproutsBackend-Prod-Deploy"
JOBS = [BACK, FRONT, ENRICH, WATER, GTM, CP, PROD_BACK, "production/Enrichment-Prod-Deploy", "software-stack-pipelines/Dev-Deploy-All"]
SCRIPTS = {
    BACK: "docker pull sproutsai1.azurecr.io/sptsbackend:latest\ndocker run -d --name sproutsbackend sptsbackend\ndocker run -d --name sproutsbackend-consumers sptsbackend",
    FRONT: "docker run -d --name sprouts-frontend sprouts-frontend",
    ENRICH: "docker run -d --name enrichment-service sprouts-enrichment\ndocker run -d --name enrichment-temporal-worker sprouts-enrichment\nmongodb://admin:hunter2@10.0.0.4/db",
    WATER: "docker run -d --name waterfall-service sprouts-waterfall",
    GTM: "docker run -d --name sprouts-gtm-ui sprouts-gtm-ui",
    CP: "docker run -d --name interview-scoring interview-scoring",
}


class Picker:
    """Answers the pipeline question with `pick(prompt)` and approves every plan."""

    def __init__(self, pick):
        self.pick, self.prompts = pick, []

    def with_structured_output(self, schema):
        outer = self

        class Runner:
            def invoke(self, messages):
                if schema is PipelinePick:
                    text = str(messages[-1].content)
                    outer.prompts.append(text)
                    out = outer.pick(text) if callable(outer.pick) else outer.pick
                    if isinstance(out, Exception):
                        raise out
                    return out
                if schema is PlanReview:
                    return PlanReview(verdict="approve", confidence=99, concerns=[], summary="ok")
                raise RuntimeError(f"not expected: {schema.__name__}")

        return Runner()


def pick(*jobs, sure=97, decision="pick", **more):
    return PipelinePick(decision=decision, jobs=list(jobs), confidence=sure, reason="its script starts that container", **more)


@pytest.fixture()
def make(monkeypatch):
    monkeypatch.setattr(pp, "_live_script", lambda job: "")
    store = MemoryDocStore()
    set_default_store(store)
    for job, script in SCRIPTS.items():
        save_chunks(f"jenkins:{job}", "jenkins_pipeline", f"Jenkins job {job}", f"Jenkins job {job}\nPipeline script:\n{script}", store, {"read_ok": True})

    def build(answer):
        providers = mock_providers()
        providers.jenkins_jobs = lambda: list(JOBS)
        model = Picker(answer)
        svc = DecisionService(store=store, providers=providers, model=model, saver=InMemorySaver())
        set_service(svc)
        return svc, model

    yield build
    set_service(None)
    set_default_store(None)


def builds(d):
    return [s["job"] for s in d["steps"] if s["tool"] == "jenkins.build"]


def shown(prompt):
    return [line.split('"')[1] for line in prompt.splitlines() if line.startswith("<pipeline name=")]


@pytest.mark.parametrize("question, job", [
    ("deploy sproutsbackend-consumers to staging", BACK),
    ("deploy enrichment-temporal-worker", ENRICH),
    ("deploy the waterfall-service container", WATER),
    ("deploy waterfall service-3 container to staging", WATER),
    ("deploy sprouts-gtm-ui to staging", GTM),
])
def test_a_container_name_finds_the_pipeline_that_deploys_it(make, question, job):
    svc, model = make(pick(job))
    d = svc.decide("c", question, ADMIN)
    assert d["status"] == "planned", d
    assert builds(d) == [job]
    assert job in shown(model.prompts[0]) and SCRIPTS[job].splitlines()[0] in model.prompts[0]
    assert question in model.prompts[0]


def test_a_rough_name_is_settled_by_claude(make):
    svc, model = make(pick(WATER))
    d = svc.decide("c", "deploy watterfal pipeline to staging", ADMIN)
    assert builds(d) == [WATER] and len(model.prompts) == 1


def test_an_exact_pipeline_name_goes_straight_to_the_job(make):
    svc, model = make(RuntimeError("must not be asked"))
    d = svc.decide("c", "deploy SproutsBackend-Dev-Deploy", ADMIN)
    assert builds(d) == [BACK] and model.prompts == []


def test_only_pipelines_of_the_environment_are_shown_and_logins_are_removed(make):
    svc, model = make(pick(ENRICH))
    svc.decide("c", "deploy enrichment service to staging", ADMIN)
    assert not [j for j in shown(model.prompts[0]) if j.startswith(("production/", "candidate-platform/"))]
    assert "hunter2" not in model.prompts[0]


@pytest.mark.parametrize("answer", [
    pick(PROD_BACK), pick("made/Up-Job"), pick(BACK, sure=60), pick(BACK, ENRICH, decision="ask"), pick(BACK, unmatched=["foo service"]),
], ids=["other environment", "unknown job", "not sure", "asks", "one name has no pipeline"])
def test_an_unsure_or_wrong_answer_is_asked_and_starts_nothing(make, answer):
    svc, _ = make(answer)
    d = svc.decide("c", "deploy sproutsbackend-consumers to staging", ADMIN)
    assert d["status"] == "awaiting_choice" and not d["steps"]
    assert {o["name"] for o in d["choice"]["options"]} <= {BACK, FRONT, ENRICH, WATER, GTM}


def test_candidate_platform_is_never_used_without_being_named(make):
    svc, _ = make(pick(CP))
    d = svc.decide("c", "deploy interview scoring to staging", ADMIN)
    assert d["status"] == "awaiting_choice" and "candidate platform" in d["choice"]["reason"]


def test_without_an_answer_the_name_rules_decide(make):
    svc, _ = make(RuntimeError("down"))
    assert builds(svc.decide("c", "deploy sprouts backend to staging", ADMIN)) == [BACK]


def test_every_named_target_gets_its_own_pipeline(make):
    svc, model = make(lambda text: pick(GTM if "gtm" in text.split("settle now: ")[1].split("\n")[0] else WATER))
    d = svc.decide("c", "deploy waterfall-service and sprouts-gtm-ui", ADMIN)
    assert builds(d) == [WATER, GTM], d
    assert len(model.prompts) == 2


def test_two_containers_in_one_answer_are_both_deployed_and_neither_is_dropped(make):
    question = "deploy enrichment-temporal-worker and sproutsbackend-consumers"
    svc, _ = make(pick(ENRICH, BACK))
    assert builds(svc.decide("c", question, ADMIN)) == [ENRICH, BACK]
    svc, _ = make(pick(ENRICH))
    d = svc.decide("c2", question, ADMIN)
    assert d["status"] == "awaiting_choice" and "2 containers" in d["choice"]["reason"]


def test_the_pipeline_stays_the_same_after_the_tag_is_picked(make):
    answers = [pick(PROD_BACK), pick("production/Enrichment-Prod-Deploy")]
    svc, model = make(lambda text: answers.pop(0))
    d = svc.decide("c", "deploy sproutsbackend-consumers to production", ADMIN)
    assert d["choice"]["kind"] == "tag"
    d = svc.choose("c", d["choice"]["choice_id"], "o1", ADMIN)
    assert builds(d) == [PROD_BACK] and len(model.prompts) == 1


def test_containers_are_read_with_copies_and_live_images():
    images = pp.container_images("prod", [{"name": "new-thing-2", "image": "reg.io/new-image:1.2"}])
    assert pp.named_containers("deploy new-thing-7 to prod", images) == {"new-thing": "new-image"}
    assert pp.named_containers("deploy resume-match-consumer-deepseek-4", images) == {"resume-match-consumer-deepseek": "queue-manager-nlp-match"}
    assert pp.named_containers("deploy it again", images) == {}
