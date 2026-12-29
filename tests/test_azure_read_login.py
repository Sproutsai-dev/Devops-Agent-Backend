"""Azure reads use the login that can see the subscription."""

from types import SimpleNamespace

import httpx
import pytest

from app.connectors import live


@pytest.fixture
def azure(monkeypatch):
    seen = {"env": 0, "file": 0}

    class Credential:
        def __init__(self, name):
            self.name = name

        def get_token(self, scope):
            return SimpleNamespace(token=self.name)

    def answer(request):
        name = request.headers["authorization"].removeprefix("Bearer ")
        return httpx.Response(200, json={"value": [{}] * seen[name]})

    client = httpx.Client
    monkeypatch.setattr(live.httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(answer)))
    monkeypatch.setattr("app.secrets.vault._identities", lambda: [("environment", Credential("env")), ("keyfile", Credential("file"))])
    monkeypatch.setattr("app.secrets.vault.load_azure_credentials", lambda: None)
    monkeypatch.setattr(live, "_secret", lambda *names: "sub1")
    monkeypatch.setattr(live, "_arm_choice", {})
    return seen


def test_the_keyfile_login_is_used_when_the_first_sees_nothing(azure):
    azure["file"] = 3
    assert live._arm_token() == "file"
    assert live.probe_connector("azure")["ok"] is True


def test_the_environment_login_stays_first_on_a_tie(azure):
    azure.update(env=2, file=2)
    assert live._arm_token() == "env"


def test_no_access_is_not_reported_as_reachable(azure):
    result = live.probe_connector("azure")
    assert result["ok"] is False and "Reader role" in result["detail"]
