"""Key Vault: the keyfile login is used when Azure refuses the one in the environment, and a refusal is told as one."""

import json
from types import SimpleNamespace

import pytest
from azure.core.exceptions import HttpResponseError, ResourceNotFoundError

from app.secrets import vault as module
from app.store import mongo_client


def _forbidden(code, text="Client address: 20.244.12.136"):
    exc = HttpResponseError(message=text)
    exc.status_code = 403
    exc.error = SimpleNamespace(code="Forbidden", innererror={"code": code})
    return exc


@pytest.fixture
def azure(monkeypatch, tmp_path):
    """Two logins against one vault. rules: app id -> an error to raise, or the stored secrets."""
    rules, asked = {}, []
    keyfile = tmp_path / "keyfile.json"
    keyfile.write_text(json.dumps({"appId": "file-app", "password": "file-secret", "tenant": "t"}))
    for name, value in {"AZURE_CLIENT_ID": "env-app", "AZURE_CLIENT_SECRET": "s", "AZURE_TENANT_ID": "t", "AZURE_KEYFILE_PATH": str(keyfile), "AZURE_KEY_VAULT_URL": "https://v.test/", "OPS_ENV": "staging"}.items():
        monkeypatch.setenv(name, value)

    class Client:
        def __init__(self, vault_url, credential):
            self.app = credential

        def get_secret(self, name):
            asked.append(self.app)
            rule = rules[self.app]
            if isinstance(rule, Exception):
                raise rule
            if name not in rule:
                raise ResourceNotFoundError(message="not found")
            return SimpleNamespace(value=rule[name])

    monkeypatch.setattr("azure.keyvault.secrets.SecretClient", Client)
    monkeypatch.setattr("azure.identity.DefaultAzureCredential", lambda: "env-app")
    monkeypatch.setattr("azure.identity.ClientSecretCredential", lambda tenant, app, secret: app)
    monkeypatch.setattr(module, "_credentials_loaded", True)
    monkeypatch.setattr(module, "_clients", [])
    monkeypatch.setattr(module, "_refusal", "")
    return SimpleNamespace(rules=rules, asked=asked, keyfile=keyfile)


def test_the_keyfile_login_is_used_when_the_first_is_refused(azure):
    azure.rules.update({"env-app": _forbidden("ForbiddenByRbac"), "file-app": {"sw-staging-MONGODB": "uri"}})
    assert module.vault.read_vault("MONGODB") == ("uri", "sw-staging-MONGODB")
    assert module.refusal() == ""
    # The login that worked goes first from now on.
    azure.asked.clear()
    module.vault.read_vault("MONGODB")
    assert azure.asked == ["file-app"]


def test_a_missing_secret_is_not_a_refusal(azure):
    azure.rules.update({"env-app": {}, "file-app": {"sw-staging-MONGODB": "uri"}})
    assert module.vault.read_vault("MONGODB") == (None, None)
    assert set(azure.asked) == {"env-app"} and module.refusal() == ""


def test_the_same_app_is_not_tried_twice(azure):
    azure.keyfile.write_text(json.dumps({"appId": "env-app", "password": "s", "tenant": "t"}))
    azure.rules["env-app"] = _forbidden("ForbiddenByFirewall")
    module.vault.read_vault("SES-SMTP-PASSWORD")
    assert len(module._clients) == 1


def test_the_database_error_says_why_the_vault_refused(azure, monkeypatch):
    azure.rules.update({"env-app": _forbidden("ForbiddenByFirewall"), "file-app": _forbidden("ForbiddenByFirewall")})
    monkeypatch.setenv("MONGO_URI", "")
    monkeypatch.setattr(mongo_client, "_open_client", lambda uri: None)
    monkeypatch.setattr(mongo_client, "_status", {})
    detail = mongo_client.connect_from_keyvault()["detail"]
    assert "ForbiddenByFirewall" in detail and "20.244.12.136" in detail and "network rules" in detail
    assert "is not in Key Vault" not in detail and "secret" not in detail.lower().replace("secrets", "")
