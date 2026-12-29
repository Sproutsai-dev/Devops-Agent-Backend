"""Who answers a call to /api/v1: this process for the engine, the engine for everybody else."""

import httpx
import pytest
from fastapi.testclient import TestClient

from app import engine_process
from app.api import gateway
from app.main import app

client = TestClient(app)


@pytest.fixture
def engine(monkeypatch):
    seen = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, stream=httpx.ByteStream(b'{"from":"engine"}'), headers={"content-type": "application/json", "content-disposition": "attachment"})

    monkeypatch.setenv("ENGINE", "on")
    monkeypatch.setattr(gateway, "_client", httpx.AsyncClient(transport=httpx.MockTransport(answer)))
    return seen


def test_a_person_or_an_agent_gets_the_engine_with_their_token(engine):
    res = client.post("/api/v1/runs/a%3Ab/approve?x=1", json={"a": 1}, headers={"authorization": "Bearer jwt"})
    assert (res.status_code, res.json()) == (201, {"from": "engine"})
    assert res.headers["content-disposition"] == "attachment" and res.headers["x-frame-options"] == "DENY"
    assert str(engine[0].url) == "http://127.0.0.1:8848/api/v1/runs/a%3Ab/approve?x=1"
    assert engine[0].headers["authorization"] == "Bearer jwt" and engine[0].content == b'{"a":1}'


def test_the_engine_itself_is_answered_here_and_needs_the_token(engine, monkeypatch):
    monkeypatch.setenv("OPS_INTERNAL_TOKEN", "right")
    assert client.get("/api/v1/me", headers={"x-ops-role": "admin", "x-ops-token": "right"}).json()["user"]["role"] == "admin"
    for headers in ({"x-ops-role": "admin"}, {"x-ops-role": "admin", "x-ops-token": "wrong"}, {"x-ops-user": "me"}):
        assert client.get("/api/v1/me", headers=headers).status_code == 401
    assert not engine


def test_many_calls_of_one_page_are_not_limited(engine):
    assert {client.get("/api/v1/live").status_code for _ in range(130)} == {201}


def test_a_stopped_engine_is_a_503_and_not_ready(monkeypatch):
    def refuse(request):
        raise httpx.ConnectError("refused")

    monkeypatch.setenv("ENGINE", "on")
    monkeypatch.setattr(gateway, "_client", httpx.AsyncClient(transport=httpx.MockTransport(refuse)))
    assert client.get("/api/v1/chats").status_code == 503
    assert client.get("/ready").status_code == 503
    assert client.get("/health").status_code == 200


def test_fixture_connectors_need_no_engine(monkeypatch):
    monkeypatch.delenv("ENGINE", raising=False)
    assert not engine_process.wanted()
    monkeypatch.setenv("MOCK_CONNECTORS", "false")
    assert engine_process.wanted()
