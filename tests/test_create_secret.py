"""Settings, Key Vault: a secret is in the vault or the admin is told why not, and the agent's own names are out of reach."""

import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from azure.core.exceptions import HttpResponseError
from fastapi.testclient import TestClient

from app.main import app
from app.secrets import create
from app.secrets import vault as module

URL = "/api/v1/internal/keyvault"
ADMIN = {"x-ops-role": "admin", "x-ops-user": "u1"}


def _refusal(status, code):
    exc = HttpResponseError(message="Client address: 20.244.12.136")
    exc.status_code = status
    exc.error = SimpleNamespace(code=code, innererror={"code": code})
    return exc


class Client:
    def __init__(self, error=None, **stored):
        self.stored, self.error = stored, error

    def list_properties_of_secret_versions(self, name):
        return iter([SimpleNamespace(name=name)] if name in self.stored else [])

    def set_secret(self, name, value):
        if self.error:
            raise self.error
        self.stored[name] = value


@pytest.fixture
def azure(monkeypatch):
    monkeypatch.setenv("AZURE_KEY_VAULT_URL", "https://sprouts-test-1.vault.azure.net/")
    monkeypatch.setattr(module.vault, "_memory", {})
    logins = []
    monkeypatch.setattr(module, "vault_clients", lambda: logins)
    return logins


def _save(name="partner-key", value="s3cr3t-value", role=ADMIN, **extra):
    return TestClient(app, headers=role).post(URL, json={"name": name, "value": value, **extra})


def test_a_new_secret_is_saved_exactly_as_entered(azure, caplog):
    client = Client()
    azure.append(("environment", client))
    with caplog.at_level("INFO"):
        res = _save(value='{\n "a": 1\n}\n')
    assert res.json() == {"name": "partner-key", "vault": "sprouts-test-1", "replaced": False}
    assert client.stored == {"partner-key": '{\n "a": 1\n}\n'}
    assert '"a"' not in caplog.text


def test_a_refused_write_is_an_error_and_nothing_is_kept(azure, caplog):
    azure.append(("environment", Client(_refusal(403, "ForbiddenByRbac"))))
    with caplog.at_level("INFO"):
        res = _save()
    assert res.status_code == 502
    assert "was not saved" in res.json()["detail"] and "Key Vault Secrets Officer" in res.json()["detail"]
    assert "s3cr3t-value" not in res.text + caplog.text
    assert module.vault._memory == {}


def test_the_second_login_is_used_when_the_first_may_not_write(azure):
    second = Client()
    azure.extend([("environment", Client(_refusal(403, "ForbiddenByRbac"))), ("keyfile", second)])
    assert _save().status_code == 200 and "partner-key" in second.stored


def test_an_existing_name_needs_replace(azure):
    client = Client(**{"partner-key": "old"})
    azure.append(("environment", client))
    res = _save()
    assert (res.status_code, res.json()["exists"], client.stored["partner-key"]) == (409, True, "old")
    assert _save(replace=True).json()["replaced"] is True
    assert client.stored["partner-key"] == "s3cr3t-value"


def test_a_deleted_name_that_azure_still_holds_is_told(azure):
    azure.append(("environment", Client(_refusal(409, "ObjectIsDeletedButRecoverable"))))
    res = _save()
    assert res.status_code == 409 and res.json()["exists"] is False and "purge" in res.json()["detail"]


@pytest.mark.parametrize("name", ["MONGODB", "mongodb", "sw-staging-MONGODB", "nlp-prod-SW-MONGODB", "sw-local-MONGODB", "AWS-ACCESS-KEY-ID", "nlp-GITHUB-TOKEN", "SES-SMTP-PASSWORD", "llm-primary", "connector-x"])
def test_the_agents_own_names_are_refused_even_with_replace(azure, name):
    client = Client()
    azure.append(("environment", client))
    assert _save(name=name, replace=True).status_code == 409
    assert client.stored == {}


def test_every_name_the_code_reads_is_protected():
    code = "\n".join(path.read_text() for path in Path(create.__file__).parents[1].rglob("*.py"))
    read = {name for call in re.findall(r'\b_secret\(((?:"[\w-]+"(?:, )?)+)', code) for name in re.findall(r'"([\w-]+)"', call)}
    read |= set(re.findall(r'\bread_vault\("([\w-]+)"', code))
    read |= {candidate for name in module.EXPECTED_SECRETS for candidate in module._candidate_names(name)}
    assert len(read) > 20
    assert [name for name in sorted(read) if not create.used_by_the_agent(name)] == []


@pytest.mark.parametrize("name,value", [("my_key", "v"), ("a.b", "v"), ("", "v"), ("x" * 128, "v"), ("ok", " "), ("ok", "x" * 25601)])
def test_what_azure_would_refuse_is_refused_here(azure, name, value):
    azure.append(("environment", Client()))
    assert _save(name=name, value=value).status_code == 400


def test_admins_only(azure):
    azure.append(("environment", Client()))
    assert _save(role={"x-ops-role": "member"}).status_code == 403
