"""/internal/decide with deploy_only: the question came from another agent, so only a deploy may start from it."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from langgraph.checkpoint.memory import InMemorySaver

import app.api.decide_routes as routes
from app.decide.providers import mock_providers
from app.decide.service import DecisionService, set_service
from app.decide.store import MemoryDocStore, set_default_store
from app.main import app

HEADERS = {"x-ops-role": "admin", "x-ops-user": "sdlc-agent", "x-ops-email": "", "x-ops-name": "SDLC agent"}


@pytest.fixture()
def ask(monkeypatch):
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    monkeypatch.delenv("OPS_INTERNAL_TOKEN", raising=False)
    store = MemoryDocStore()
    set_default_store(store)
    set_service(DecisionService(store=store, providers=mock_providers(), model=None, saver=InMemorySaver()))
    client = TestClient(app)

    def send(path, body):
        res = client.post(f"/api/v1/internal/{path}", json=body, headers=HEADERS)
        assert res.status_code == 200, res.text
        return res.json()

    yield send
    set_service(None)
    set_default_store(None)


def gate(ask, decision, run_id):
    return ask("runs/register", {"run_id": run_id, "decision_id": decision["id"]})["state"]


def test_staging_starts_at_once(ask):
    d = ask("decide", {"chat_id": "a", "question": "deploy sprouts backend to staging", "client_turn_id": "1", "deploy_only": True})
    assert d["status"] == "planned" and gate(ask, d, "R-1") == "approved"


def test_production_waits_for_an_admin_unless_switched_off(ask):
    question = "deploy llm gateway to production with tag 0.01.29.01"
    d = ask("decide", {"chat_id": "b", "question": question, "client_turn_id": "2", "deploy_only": True})
    assert d["status"] == "planned" and d["needs_approval"] and gate(ask, d, "R-2") == "awaiting_approval"
    d = ask("decide", {"chat_id": "c", "question": question, "client_turn_id": "3", "deploy_only": True, "approve_production": False})
    assert gate(ask, d, "R-3") == "approved"
    d = ask("decide", {"chat_id": "d", "question": question, "client_turn_id": "4"})
    assert gate(ask, d, "R-4") == "approved"  # a person's own order is as before


def test_no_fix_loop_starts(ask, monkeypatch):
    def never(*_):
        raise AssertionError("a fix loop was started")

    monkeypatch.setattr(routes, "_with_remediation", never)
    d = ask("decide", {"chat_id": "e", "question": "sprouts backend is crashing on staging, fix it", "client_turn_id": "5", "deploy_only": True})
    assert d["status"] != "running"
