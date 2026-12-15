"""Hosted LLM mode refuses pasted vendor keys (production Key Vault path)."""

from fastapi.testclient import TestClient

from app.main import app, llm

client = TestClient(app)


def test_hosted_mode_refuses_pasted_key():
    llm.mode = "hosted"
    res = client.post(
        "/api/v1/settings/llm/detect",
        json={"key": "sk-test-not-a-real-key", "base_url": ""},
        headers={"sec-fetch-site": "same-origin", "x-ops-role": "admin", "x-ops-user": "u_admin"},
    )
    assert res.status_code == 409
    assert "Hosted LLM" in res.json()["detail"]


def test_switch_to_api_key_mode():
    res = client.post(
        "/api/v1/settings/llm",
        json={"mode": "api_key"},
        headers={"sec-fetch-site": "same-origin", "x-ops-role": "admin", "x-ops-user": "u_admin"},
    )
    assert res.status_code == 200
    assert res.json()["llm"]["mode"] == "api_key"
    llm.mode = "hosted"
