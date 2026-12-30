"""Sign in with GitHub, Microsoft, Google and AWS. Fake providers; no network and no vault."""

import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from app.connect import accounts
from app.connectors import aws, live
from app.main import app

ADMIN = {"x-ops-role": "admin", "x-ops-user": "u1"}
BACK = "https://console.test/api/v1/oauth/{}/callback"


@pytest.fixture(autouse=True)
def world(monkeypatch):
    for name in ("_kept", "_unsaved", "_retry_at", "_problem", "_pending", "_device", "_values"):
        monkeypatch.setattr(accounts, name, {})
    monkeypatch.setattr(accounts, "_silent", set())
    for name in ("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "AWS_SSO_START_URL", "AWS_SSO_REGION", "AWS_OPS_PROFILE", "AWS_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AZURE_TENANT_ID", "tenant-1")
    monkeypatch.setenv("AZURE_CLIENT_ID", "env-app-id")
    monkeypatch.setenv("AZURE_CLIENT_SECRET", "env-secret")
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "sub-1")
    vault = {}
    monkeypatch.setattr(accounts, "_vault_read", vault.get)
    monkeypatch.setattr(accounts, "_vault_write", vault.__setitem__)
    calls, answers = [], {}

    def http(method, url, **kwargs):
        calls.append((method, url, kwargs))
        found = next((value for part, value in answers.items() if part in url), None)
        assert found is not None, url
        status, body = found
        return httpx.Response(status, json=body)

    monkeypatch.setattr(accounts, "_http", http)
    return type("World", (), {"vault": vault, "calls": calls, "answers": answers})


def _begin(pid, user="u1"):
    url = accounts.start(pid, user, BACK.format(pid))
    return url, {key: value[0] for key, value in parse_qs(urlparse(url).query).items()}


def _id_token(**claims):
    return "h." + base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode() + ".s"


def _github(world, token="gho_1", scope="read:user,repo"):
    world.vault.update({"GITHUB-CLIENT-ID": "client-1234", "GITHUB-CLIENT-SECRET": "shh"})
    world.answers.update({"login/oauth/access_token": (200, {"access_token": token, "scope": scope}), "api.github.com/user": (200, {"login": "asha"})})


def _azure(world, rows=("sub-1",), **token):
    world.answers.update({
        "/token": (200, {"access_token": "arm-1", "refresh_token": "r1", "expires_in": 3600, "id_token": _id_token(preferred_username="asha@example.test"), **token}),
        "/subscriptions": (200, {"value": [{"subscriptionId": row, "displayName": row} for row in rows]}),
    })


def test_a_provider_without_an_app_is_told_in_words():
    res = TestClient(app, headers=ADMIN).post("/api/v1/internal/connect/github/start", json={"redirect_uri": "x"})
    assert res.status_code == 400 and res.json()["detail"].endswith("Missing in Key Vault: GITHUB-CLIENT-ID, GITHUB-CLIENT-SECRET.")
    cards = {card["id"]: card for card in accounts.cards()}
    assert [cards[pid]["ready"] for pid in ("github", "azure", "aws", "gcp")] == [False, True, False, False]
    assert "AWS-SSO-START-URL" in cards["aws"]["missing"] and cards["azure"]["missing"] == ""


def test_the_values_are_read_from_the_server_only_and_need_no_restart(world, monkeypatch):
    world.vault["GITHUB-CLIENT-ID"] = "client-1234"
    assert accounts.cards()[0]["missing"].endswith("Missing in Key Vault: GITHUB-CLIENT-SECRET.")
    world.vault["GITHUB-CLIENT-SECRET"] = "shh"
    accounts._values.clear()
    card = accounts.cards()[0]
    assert card["ready"] and "client-1234" not in json.dumps(card)
    assert TestClient(app, headers=ADMIN).post("/api/v1/internal/connect/github/app", json={"client_id": "x"}).status_code in (404, 405)
    # An ID in Key Vault and a secret in the environment are not one app.
    del world.vault["GITHUB-CLIENT-SECRET"]
    accounts._values.clear()
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "other")
    assert not accounts.cards()[0]["ready"]


def test_a_silent_vault_is_not_called_missing(world, monkeypatch):
    monkeypatch.setattr(accounts, "_vault_read", lambda name: 1 / 0)
    assert "did not answer" in accounts.cards()[0]["missing"]


def test_github_sign_in_is_kept_and_used(world):
    _github(world)
    url, query = _begin("github")
    assert url.startswith("https://github.com/login/oauth/authorize?") and query["redirect_uri"] == BACK.format("github")
    accounts.finish("github", "u1", {"state": query["state"], "code": "c"})
    sent = world.calls[0][2]["data"]
    # PKCE: the code only works together with the verifier behind the challenge.
    assert base64.urlsafe_b64encode(hashlib.sha256(sent["code_verifier"].encode()).digest()).rstrip(b"=").decode() == query["code_challenge"]
    assert sent["redirect_uri"] == BACK.format("github")
    assert live._github_token() == "gho_1"
    # After a restart the sign-in comes back from Key Vault.
    accounts._kept.clear()
    assert accounts.access_token("github") == "gho_1"
    assert all("_" not in name for name in world.vault)
    card = accounts.cards()[0]
    assert (card["state"], card["account"], card["unsaved"]) == ("connected", "asha", "")
    assert "gho_1" not in json.dumps(accounts.cards()) and "shh" not in json.dumps(accounts.cards())


def test_an_expiring_github_token_is_renewed_and_the_new_pair_is_kept(world):
    """GitHub takes each refresh token once, so the new one must be in Key Vault at once."""
    _github(world)
    world.answers["login/oauth/access_token"] = (200, {"access_token": "ghu_1", "refresh_token": "ghr_1", "expires_in": 28800, "scope": "read:user,repo"})
    _url, query = _begin("github")
    accounts.finish("github", "u1", {"state": query["state"], "code": "c"})
    accounts._kept["connector-github-login"]["expires_at"] = time.time() - 1
    world.answers["login/oauth/access_token"] = (200, {"access_token": "ghu_2", "refresh_token": "ghr_2", "expires_in": 28800, "scope": "read:user,repo"})
    assert accounts.access_token("github") == "ghu_2"
    assert world.calls[-1][2]["data"]["refresh_token"] == "ghr_1"
    accounts._kept.clear()
    assert accounts.access_token("github") == "ghu_2" and "ghr_2" in world.vault["connector-github-login"]


@pytest.mark.parametrize("change", [{"state": "other"}, {"user": "u2"}, {"pid": "azure"}, {"late": True}, {"twice": True}])
def test_a_link_this_console_did_not_start_connects_nothing(world, change):
    _github(world)
    _url, query = _begin("github")
    if change.get("late"):
        accounts._pending[query["state"]]["until"] = time.time() - 1
    if change.get("twice"):
        accounts.finish("github", "u1", {"state": query["state"], "code": "c"})
        accounts._put("github", "login", {})
    with pytest.raises(accounts.Refused):
        accounts.finish(change.get("pid", "github"), change.get("user", "u1"), {"state": change.get("state", query["state"]), "code": "c"})
    assert accounts.access_token("github") == "" and accounts._problem == {}


def test_missing_repository_access_is_refused(world):
    _github(world, scope="read:user")
    _url, query = _begin("github")
    with pytest.raises(accounts.Refused, match="repositories"):
        accounts.finish("github", "u1", {"state": query["state"], "code": "c"})
    assert "repositories" in accounts.cards()[0]["problem"]


def test_a_refused_vault_is_told_on_the_card(world, monkeypatch):
    def refuse(_name, _value):
        raise RuntimeError("x")

    monkeypatch.setattr(accounts, "_vault_write", refuse)
    _github(world)
    _url, query = _begin("github")
    accounts.finish("github", "u1", {"state": query["state"], "code": "c"})
    card = accounts.cards()[0]
    assert card["state"] == "connected" and card["unsaved"]


def test_a_vault_that_does_not_answer_is_asked_again(world, monkeypatch):
    world.vault["connector-github-login"] = json.dumps({"access_token": "gho_1"})
    monkeypatch.setattr(accounts, "_vault_read", lambda name: 1 / 0)
    assert accounts.access_token("github") == ""
    monkeypatch.setattr(accounts, "_vault_read", world.vault.get)
    accounts._retry_at.clear()
    assert accounts.access_token("github") == "gho_1"


def test_microsoft_is_renewed_and_shown_with_its_subscriptions(world):
    _azure(world)
    url, query = _begin("azure")
    assert "login.microsoftonline.com/tenant-1/" in url and query["client_id"] == "env-app-id" and "offline_access" in query["scope"]
    accounts.finish("azure", "u1", {"state": query["state"], "code": "c"})
    card = accounts.cards()[1]
    assert (card["account"], card["sees"], card["warning"]) == ("asha@example.test", ["sub-1"], "")
    accounts._kept["connector-azure-login"]["expires_at"] = time.time() + 100
    _azure(world, access_token="arm-2", refresh_token="r2")
    assert accounts.access_token("azure") == "arm-2"
    assert world.calls[-1][2]["data"]["refresh_token"] == "r1"
    assert accounts.access_token("azure") == "arm-2"
    assert accounts._kept["connector-azure-login"]["refresh_token"] == "r2"


def test_an_outage_is_not_the_end_of_a_sign_in_but_a_refusal_is(world):
    _azure(world)
    _url, query = _begin("azure")
    accounts.finish("azure", "u1", {"state": query["state"], "code": "c"})
    accounts._kept["connector-azure-login"]["expires_at"] = time.time() - 1
    world.answers["/token"] = (503, {"error": "temporarily_unavailable"})
    assert accounts.access_token("azure") == "" and accounts.cards()[1]["state"] == "connected"
    accounts._kept["connector-azure-login"].pop("retry_at")
    world.answers["/token"] = (400, {"error": "invalid_grant", "error_description": "AADSTS700082: expired. Trace ID: 1"})
    assert accounts.access_token("azure") == ""
    assert accounts.cards()[1]["state"] == "ended" and "Sign in again" in accounts.cards()[1]["problem"]


def test_an_account_without_the_subscription_is_told(world):
    _azure(world, rows=("other",))
    _url, query = _begin("azure")
    accounts.finish("azure", "u1", {"state": query["state"], "code": "c"})
    assert "Reader" in accounts.cards()[1]["warning"]


def test_the_providers_reason_reaches_the_card(world):
    _url, query = _begin("azure")
    with pytest.raises(accounts.Refused):
        accounts.finish("azure", "u1", {"state": query["state"], "error": "server_error", "error_description": "AADSTS1: no role. Trace ID: 5"})
    assert "AADSTS1: no role." in accounts.cards()[1]["problem"] and "Trace" not in accounts.cards()[1]["problem"]


def test_google_asks_for_reading_only_and_lists_projects(world, monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "g-client-1")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "g")
    _url, query = _begin("gcp")
    assert query["access_type"] == "offline" and query["scope"].endswith("cloud-platform.read-only")
    world.answers.update({
        "oauth2.googleapis.com/token": (200, {"access_token": "g1", "refresh_token": "r", "expires_in": 3600, "scope": f"openid {accounts.GCP_SCOPE}", "id_token": _id_token(email="a@example.test")}),
        "projects:search": (200, {"projects": [{"projectId": "shop", "state": "ACTIVE"}, {"projectId": "old", "state": "DELETE_REQUESTED"}]}),
    })
    accounts.finish("gcp", "u1", {"state": query["state"], "code": "c"})
    assert accounts.cards()[3]["sees"] == ["shop"]
    assert accounts.check("gcp") == {"ok": True, "status": "ok", "detail": "Google Cloud reachable · 1 project"}


def test_members_get_nothing():
    client = TestClient(app, headers={"x-ops-role": "member"})
    assert client.get("/api/v1/internal/connect").status_code == 403
    assert client.get("/api/v1/internal/connect/github/token").status_code == 403
    assert TestClient(app, headers=ADMIN).get("/api/v1/internal/connect/aws/token").status_code == 404


class FakeAws:
    """sso-oidc and sso as one client."""

    roles = [("111122223333", "ReadOnly")]
    pending = 1
    refuse = ""

    def register_client(self, **kwargs):
        assert "refresh_token" in kwargs["grantTypes"]
        return {"clientId": "c", "clientSecret": "s"}

    def start_device_authorization(self, **kwargs):
        return {"deviceCode": "d", "userCode": "ABCD-EFGH", "verificationUriComplete": "https://device.sso.test/?user_code=ABCD-EFGH", "expiresIn": 600, "interval": 5}

    def create_token(self, **kwargs):
        if self.refuse:
            raise ClientError({"Error": {"Code": self.refuse}}, "CreateToken")
        if self.pending:
            self.pending -= 1
            raise ClientError({"Error": {"Code": "AuthorizationPendingException"}}, "CreateToken")
        return {"accessToken": "t", "refreshToken": "r", "expiresIn": 3600}

    def get_paginator(self, name):
        rows = self.roles

        class Pages:
            def paginate(self, accessToken, accountId=""):
                if name == "list_accounts":
                    return [{"accountList": [{"accountId": key, "accountName": "shop"} for key in dict(rows)]}]
                return [{"roleList": [{"roleName": role} for key, role in rows if key == accountId]}]

        return Pages()

    def get_role_credentials(self, roleName, accountId, accessToken):
        return {"roleCredentials": {"accessKeyId": f"ASIA-{roleName}", "secretAccessKey": "s", "sessionToken": "st"}}

    def logout(self, accessToken):
        return {}


@pytest.fixture
def sso(monkeypatch, world):
    fake = FakeAws()
    monkeypatch.setattr(accounts, "_aws_client", lambda service, region: fake)
    monkeypatch.setenv("AWS_ALLOW_IN_TESTS", "1")
    monkeypatch.setattr(aws, "_vault", lambda name: {"aws-access-key-id": "AKIA-KEYS", "aws-secret-access-key": "b"}.get(name, ""))
    monkeypatch.setattr(aws, "_cached", {"at": 0.0, "session": None, "source": "", "error": ""})
    monkeypatch.setattr(aws, "readonly_session", lambda force=False: None)
    world.vault["AWS-SSO-START-URL"] = "https://d-1234567890.awsapps.com/start"
    return fake


def _key():
    made = aws.session(force=True)
    return made.get_credentials().access_key if made else None


def test_aws_waits_for_the_code_and_then_works_with_the_only_role(sso):
    assert _key() == "AKIA-KEYS"
    assert accounts.aws_start("u1")["code"] == "ABCD-EFGH"
    assert accounts.aws_poll("u1") == {"state": "waiting"}
    assert accounts.aws_poll("u1") == {"state": "connected"}
    assert _key() == "ASIA-ReadOnly" and "AWS sign-in" in aws._cached["source"]
    accounts.disconnect("aws")
    assert _key() == "AKIA-KEYS"


def test_aws_asks_which_role_when_there_are_several(sso):
    sso.roles = [("111122223333", "ReadOnly"), ("111122223333", "Admin")]
    sso.pending = 0
    accounts.aws_start("u1")
    assert [row["role"] for row in accounts.aws_poll("u1")["roles"]] == ["ReadOnly", "Admin"]
    assert accounts.aws_poll("u1")["state"] == "choose"
    assert _key() == "AKIA-KEYS"
    with pytest.raises(accounts.Refused):
        accounts.aws_choose("u1", "111122223333", "Root")
    accounts.aws_choose("u1", "111122223333", "Admin")
    assert _key() == "ASIA-Admin"


@pytest.mark.parametrize("account,key", [("111122223333", "AKIA-KEYS"), ("999900001111", None)])
def test_an_ended_aws_sign_in_uses_the_keys_of_the_same_account_only(sso, monkeypatch, account, key):
    sso.pending = 0
    accounts.aws_start("u1")
    accounts.aws_poll("u1")
    accounts._kept["connector-aws-login"]["expires_at"] = time.time() - 1
    sso.refuse = "InvalidGrantException"
    monkeypatch.setattr(aws, "_account_of", lambda made: account)
    assert _key() == key
    if key is None:
        assert "Sign in again" in aws.call("ec2", "describe_regions")["summary"]
        assert "Sign in again" in aws.status()["error"]
