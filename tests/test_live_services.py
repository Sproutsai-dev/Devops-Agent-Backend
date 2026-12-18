"""Services that are running but not in services.yaml, and questions that name no service at all."""

from __future__ import annotations

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.agents.operations.graphs import build_operations_plan
from app.decide.providers import mock_providers, set_providers
from app.decide.service import DecisionService, set_service
from app.decide.store import MemoryDocStore, set_default_store
from app.mcp.server import investigation_steps

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}

LIVE = [
    {"name": "qwen36-prod", "hosts": ["spark-539e", "spark-dd23"], "logs": False},
    {"name": "dcgm-exporter", "hosts": ["spark-539e", "spark-dd23"], "logs": False},
    {"name": "metantz-consumer", "hosts": ["metantz-prod-vm"], "logs": True},
]


@pytest.fixture()
def service():
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    providers.live_services = lambda: list(LIVE)
    set_providers(providers)
    svc = DecisionService(store=store, providers=providers, model=None, saver=InMemorySaver())
    set_service(svc)
    yield svc
    set_default_store(None)
    set_providers(None)
    set_service(None)


def _step_args(decision):
    assert decision["kind"] == "plan", decision.get("reply") or decision.get("choice")
    return decision["steps"][0]["args"]


def test_live_only_service_resolves_and_reads_its_metrics(service):
    d = service.decide("c1", "Why is qwen36-prod slow since 3 pm?", ADMIN)
    assert d["intent"] == "metrics"
    svc_res = next(r for r in d["resolutions"] if r["kind"] == "service")
    assert svc_res["rule"] == "live_service" and svc_res["confidence"] == 100
    args = _step_args(d)
    assert d["steps"][0]["tool"] == "prom.query"
    assert args["service"] == "qwen36-prod" and args["container"] == "qwen36-prod"
    assert set(args["instances"].split(",")) == {"spark-539e", "spark-dd23"}
    assert "does not name a service from the registry" not in (d.get("reply") or "")


def test_named_host_narrows_the_read(service):
    d = service.decide("c2", "why is qwen36-prod slow on spark-dd23", ADMIN)
    assert _step_args(d)["instances"] == "spark-dd23"


def test_live_service_without_loki_logs_says_so(service):
    d = service.decide("c3", "show logs for qwen36-prod", ADMIN)
    assert d["kind"] == "reply"
    assert "Loki has no logs" in d["reply"]


def test_unknown_service_gets_a_choice_card_not_the_registry_reply(service):
    d = service.decide("c4", "why is qwen-prod slow", ADMIN)
    assert d["kind"] == "awaiting_choice" or d["kind"] == "choice"
    names = [o["name"] for o in d["choice"]["options"]]
    assert "qwen36-prod" in names
    assert "sptsbackend" not in names


def test_no_candidates_says_what_was_searched(service):
    d = service.decide("c5", "why is zzzzqq slow", ADMIN)
    assert d["kind"] == "reply"
    assert "does not name a service from the registry" not in d["reply"]
    assert "I searched the service registry" in d["reply"]
    assert "sptsbackend" not in d["reply"]


def test_nothing_defaults_to_sptsbackend():
    plan = build_operations_plan("investigate", "why is everything slow today", None, None, None, type("P", (), {"role": "admin"})())
    blob = str(plan)
    assert "sptsbackend" not in blob and "sproutsbackend" not in blob
    assert investigation_steps("why is it slow", "", "", "admin") == [] or all(s["args"].get("service", "x") for s in investigation_steps("why is it slow", "", "", "admin"))
