"""The old backend release engine route is retired unless LEGACY_ENGINE is on."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
HEADERS = {"x-ops-role": "member", "x-ops-user": "u_member"}


def test_conversations_retired_when_legacy_engine_off(monkeypatch):
    monkeypatch.setenv("LEGACY_ENGINE", "off")
    res = client.post("/api/v1/conversations", json={"content": "hello"}, headers=HEADERS)
    assert res.status_code == 410 and "/api/v1/decide/" in res.json()["detail"]
    res = client.post("/api/v1/conversations/c1/messages", json={"content": "hello"}, headers=HEADERS)
    assert res.status_code == 410


def test_legacy_engine_default_is_off(monkeypatch):
    monkeypatch.delenv("LEGACY_ENGINE", raising=False)
    assert client.post("/api/v1/conversations", json={"content": "hello"}, headers=HEADERS).status_code == 410


def test_csrf_still_runs_before_the_gate(monkeypatch):
    monkeypatch.setenv("LEGACY_ENGINE", "off")
    res = client.post("/api/v1/conversations", json={"content": "hello"}, headers={"sec-fetch-site": "cross-site"})
    assert res.status_code == 403
