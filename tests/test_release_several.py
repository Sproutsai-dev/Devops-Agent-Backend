"""A release order that names several services releases all of them, or says which one it does not know."""

from __future__ import annotations

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.decide.providers import mock_providers, set_providers
from app.decide.service import DecisionService, set_service
from app.decide.store import MemoryDocStore, set_default_store

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}
FRONT, BACK, AGENTIC = "sprouts-frontend", "sptsbackend", "agentic-analytics"


@pytest.fixture()
def svc():
    store, providers = MemoryDocStore(), mock_providers()
    set_default_store(store)
    set_providers(providers)
    made = DecisionService(store=store, providers=providers, model=None, saver=InMemorySaver())
    set_service(made)
    yield made
    set_service(None)
    set_providers(None)
    set_default_store(None)


@pytest.mark.parametrize(
    "question, services, tags",
    [
        ("deploy patch release for sprouts frontend,sprouts backend,agenticanalytics service", [FRONT, BACK, AGENTIC], {}),
        ("patch release for sprouts-frontend, sptsbackend & agentic-analytics", [FRONT, BACK, AGENTIC], {}),
        ("patch release for sprouts frontend\nsprouts backend\nagentic analytics", [FRONT, BACK, AGENTIC], {}),
        ("patch release for frontend 0.01.28.04 and backend 0.01.28.07 and monitor the containers", [FRONT, BACK], {FRONT: "0.01.28.04", BACK: "0.01.28.07"}),
        ("patch release for frontend, backend but not resume match", [FRONT, BACK], {}),
        ("single service full release for sprouts backend and sprouts frontend", [BACK, FRONT], {}),
    ],
)
def test_every_named_service_is_released(svc, question, services, tags):
    d = svc.decide("c", question, ADMIN)
    assert d["kind"] == "delegate", (d["reply"], d["choice"])
    assert (d["constraints"]["services"], d["constraints"]["tags"]) == (services, tags)
    assert [r["chosen"]["name"] for r in d["resolutions"] if r["kind"] == "service"] == services
    for name in services:
        assert set(svc.registry.services[name].prod_deploy_jobs) <= set(d["constraints"]["allowed_jobs"])


@pytest.mark.parametrize(
    "question, words, suggestions",
    [
        ("patch release for sprouts frontend, foo thing and agentic analytics", "No service is called 'foo thing'", ["patch release for sprouts-frontend and agentic-analytics"]),
        ("patch release for sprouts frontend and sprots bakend", "No service is called 'sprots bakend'", ["patch release for sprouts-frontend and sptsbackend", "patch release for sprouts-frontend"]),
        ("patch release sprouts frontend sprouts backend agentic analytics", "could not tell whether all of them", ["patch release for sprouts-frontend, sptsbackend and agentic-analytics"]),
    ],
)
def test_a_name_that_is_not_clear_is_asked_about(svc, question, words, suggestions):
    d = svc.decide("c", question, ADMIN)
    assert d["kind"] == "reply" and words in d["reply"], d
    assert d["ask"]["suggestions"][: len(suggestions)] == suggestions
    again = svc.decide("c2", suggestions[0], ADMIN)
    assert again["kind"] == "delegate" and len(again["constraints"]["services"]) >= 2


def test_one_service_stays_one_service(svc):
    for question in ("patch release for agenticanalytics", "patch release for agentic analytics 0.01.28.04"):
        d = svc.decide(question, question, ADMIN)
        assert d["constraints"]["service"] == AGENTIC and "services" not in d["constraints"]


def test_a_plan_that_leaves_a_service_out_is_refused(svc):
    d = svc.decide("c", "patch release for sprouts frontend and sprouts backend", ADMIN)
    steps = []
    for name in (FRONT, BACK):
        service = svc.registry.services[name]
        steps += [{"tool": "jenkins.build", "job": job, "args": {}} for job in [service.patch_build_job, *service.prod_deploy_jobs]]
    out = svc.submit_steps(d["id"], steps[:2])
    assert out["ok"] is False and BACK in out["rejected"][0]["reason"]
    assert svc.submit_steps(d["id"], steps)["ok"] is True
