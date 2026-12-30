"""Sign in with GitHub, Microsoft, Google or AWS instead of pasting a token.

GitHub, Microsoft and Google: the OAuth authorization code flow with a one-use state and PKCE. Each needs an app
registered with the provider (client id and secret), from Key Vault or the environment. No page shows or takes them.
AWS lets no other website send people to its sign-in page and back. Its own way is IAM Identity Center's device flow:
the person confirms a code on AWS's page, picks an account and a role, and AWS hands out keys that last hours.

What is kept, as JSON, in Key Vault: connector-<id>-login (tokens). When
Key Vault refuses the write, the sign-in works until this process ends, and the card says so. Tokens are never logged.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets as random
import threading
import time
from typing import Any, Optional
from urllib.parse import urlencode

import httpx

from app.secrets import vault as store

logger = logging.getLogger(__name__)

TIMEOUT = 20.0
STATE_SECONDS = 600
# A token with less than this left is renewed, so a caller may keep one for ten minutes.
SPARE_SECONDS = 900
VALUE_SECONDS = 60
ARM = "https://management.azure.com"
GCP_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"

NAMES = {"github": "GitHub", "azure": "Azure", "aws": "AWS", "gcp": "Google Cloud"}
OAUTH = ("github", "azure", "gcp")
ENV = {
    "github": ("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET"),
    "azure": ("AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"),
    "gcp": ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"),
}


class Refused(Exception):
    """Why a step did not work, in words for the admin."""

    def __init__(self, detail: str, status: int = 400, ended: bool = False) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status = status
        # The provider ended the sign-in. Trying again with the same token cannot help.
        self.ended = ended


# What is kept -------------------------------------------------------------------------------------------

_lock = threading.RLock()
_kept: dict[str, dict[str, Any]] = {}
_unsaved: dict[str, str] = {}
_retry_at: dict[str, float] = {}
_problem: dict[str, str] = {}
_pending: dict[str, dict[str, Any]] = {}
_device: dict[str, dict[str, Any]] = {}
# The sign-in values from Key Vault: when they were read, and the names it gave no answer for.
_values: dict[str, tuple[float, str]] = {}
_silent: set[str] = set()


def _vault_read(name: str) -> Optional[str]:
    """The secret, or None when the vault has none. Raises when the vault did not answer."""
    from azure.core.exceptions import ResourceNotFoundError

    if os.environ.get("MOCK_CONNECTORS", "").lower() == "true":
        return None
    store.load_azure_credentials()
    if not (os.environ.get("AZURE_CLIENT_ID") or os.environ.get("AZURE_TENANT_ID")):
        return None
    try:
        return store.get_cred_from_voult(name)
    except ResourceNotFoundError:
        return None


def _vault_write(name: str, value: str) -> None:
    if os.environ.get("MOCK_CONNECTORS", "").lower() == "true":
        raise RuntimeError("no vault in tests")
    store.load_azure_credentials()
    store._ask_vault(lambda client: client.set_secret(name, value))


def _get(pid: str, part: str) -> dict[str, Any]:
    name = f"connector-{pid}-{part}"
    with _lock:
        if name in _kept:
            return _kept[name]
        if time.time() < _retry_at.get(name, 0):
            return {}
        try:
            found = json.loads(_vault_read(name) or "{}")
        except Exception as exc:
            # Not an answer: ask again in a minute instead of treating the account as not connected for good.
            logger.info("connection not read name=%s error=%s", name, type(exc).__name__)
            _retry_at[name] = time.time() + 60
            return {}
        _kept[name] = found if isinstance(found, dict) else {}
        return _kept[name]


def _put(pid: str, part: str, value: dict[str, Any]) -> None:
    name = f"connector-{pid}-{part}"
    with _lock:
        _kept[name] = value
        try:
            _vault_write(name, json.dumps(value))
            _unsaved.pop(name, None)
        except Exception as exc:
            from app.secrets.create import _why_not_written

            _unsaved[name] = _why_not_written(exc)
            logger.info("connection kept in memory only name=%s reason=%s", name, _unsaved[name])


def _secret_name(setting: str) -> str:
    """GITHUB_CLIENT_ID is GITHUB-CLIENT-ID in Key Vault, which takes no underscores."""
    return setting.replace("_", "-")


def _vault_value(setting: str) -> str:
    """What Key Vault has under this setting's name, read again after a minute so a new value needs no restart."""
    with _lock:
        known = _values.get(setting)
        if known and time.time() - known[0] < VALUE_SECONDS:
            return known[1]
        try:
            value = (_vault_read(_secret_name(setting)) or "").strip()
            _silent.discard(setting)
        except Exception as exc:
            logger.info("sign-in value not read name=%s error=%s", _secret_name(setting), type(exc).__name__)
            value = known[1] if known else ""
            _silent.add(setting)
        _values[setting] = (time.time(), value)
        return value


def _app(pid: str) -> dict[str, str]:
    """The app registered with the provider. Only this server has the values: Key Vault, then the environment."""
    env = [os.environ.get(name, "").strip() for name in ENV[pid]]
    # Azure's names are the service principal's own login, so only the environment is asked for them.
    vault = ["", ""] if pid == "azure" else [_vault_value(name) for name in ENV[pid]]
    # Saved on the card before the values moved to the server.
    saved = _get(pid, "app")
    pairs = (vault, [saved.get("client_id") or "", saved.get("client_secret") or ""], env)
    # An ID and a secret from two places would belong to two apps.
    client_id, client_secret = next((pair for pair in pairs if all(pair)), ("", ""))
    app = {"client_id": client_id, "client_secret": client_secret}
    if pid == "azure":
        app["tenant"] = saved.get("tenant") or os.environ.get("AZURE_TENANT_ID", "").strip()
    return app


def _missing(pid: str) -> list[str]:
    """The names to add in Key Vault before this sign-in can start. Empty when it is ready."""
    if pid == "aws":
        return [] if _sso_place()["start_url"] else [_secret_name("AWS_SSO_START_URL")]
    app = _app(pid)
    if app["client_id"] and app["client_secret"] and (pid != "azure" or app["tenant"]):
        return []
    if pid == "azure":
        return [name for name in (*ENV["azure"], "AZURE_TENANT_ID") if not os.environ.get(name, "").strip()]
    return [_secret_name(name) for name in ENV[pid] if not _vault_value(name)]


def _sso_place() -> dict[str, str]:
    saved = _get("aws", "app")
    start = _vault_value("AWS_SSO_START_URL") or saved.get("start_url") or os.environ.get("AWS_SSO_START_URL", "").strip()
    region = _vault_value("AWS_SSO_REGION") or saved.get("region") or os.environ.get("AWS_SSO_REGION", "").strip()
    return {"start_url": start, "region": region.lower() or "us-east-1"}


def _not_set_up(pid: str) -> str:
    names = _missing(pid)
    if not names:
        return ""
    if pid == "azure":
        return f"{NAMES[pid]} sign-in is not set up on the server yet. Missing in its environment: {', '.join(names)}."
    asked = ("AWS_SSO_START_URL",) if pid == "aws" else ENV[pid]
    if any(name in _silent for name in asked):
        return f"Key Vault did not answer, so the server cannot read the {NAMES[pid]} sign-in values. Try again in a minute."
    return f"{NAMES[pid]} sign-in is not set up on the server yet. Missing in Key Vault: {', '.join(names)}."


# GitHub, Microsoft, Google --------------------------------------------------------------------------------


def _endpoints(pid: str, app: dict[str, str]) -> tuple[str, str, str]:
    """(sign-in page, token address, scope)"""
    if pid == "github":
        return "https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token", "read:user repo"
    if pid == "azure":
        base = f"https://login.microsoftonline.com/{app['tenant']}/oauth2/v2.0"
        return f"{base}/authorize", f"{base}/token", f"{ARM}/user_impersonation offline_access openid profile"
    return "https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token", f"openid email {GCP_SCOPE}"


def start(pid: str, user: str, redirect_uri: str) -> str:
    """The provider's sign-in address for this person."""
    if _missing(pid):
        raise Refused(_not_set_up(pid))
    app = _app(pid)
    page, _token_url, scope = _endpoints(pid, app)
    state, verifier = random.token_urlsafe(32), random.token_urlsafe(48)
    with _lock:
        now = time.time()
        for old in [key for key, item in _pending.items() if item["until"] < now]:
            _pending.pop(old)
        _pending[state] = {"pid": pid, "user": user, "verifier": verifier, "redirect_uri": redirect_uri, "until": now + STATE_SECONDS}
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = {
        "client_id": app["client_id"], "redirect_uri": redirect_uri, "response_type": "code", "scope": scope,
        "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
    }
    if pid == "gcp":
        # Without both, Google gives no refresh token and the sign-in would end after an hour.
        query.update(access_type="offline", prompt="consent select_account")
    else:
        query["prompt"] = "select_account"
    return f"{page}?{urlencode(query)}"


def finish(pid: str, user: str, answer: dict[str, str]) -> None:
    """The provider sent the person back. Raises Refused with the reason when the account is not connected."""
    with _lock:
        begun = _pending.pop(answer.get("state") or "", None)
    # Nothing is written on the card for a link that this console did not start.
    if not begun or begun["pid"] != pid or begun["user"] != user or begun["until"] < time.time():
        raise Refused("This sign-in link was already used or is older than ten minutes. Start again.")
    try:
        if answer.get("error") or not answer.get("code"):
            raise Refused(_said(pid, answer))
        app = _app(pid)
        body = _exchange(pid, app, {"grant_type": "authorization_code", "code": answer["code"], "redirect_uri": begun["redirect_uri"], "code_verifier": begun["verifier"]})
        granted = str(body.get("scope") or "")
        if pid == "gcp" and GCP_SCOPE not in granted.split():
            raise Refused("Google signed you in without access to Google Cloud. Start again and tick the Google Cloud box.")
        if pid == "github" and "repo" not in re.split(r"[\s,]+", granted):
            raise Refused("GitHub signed you in without access to repositories. Start again and allow it.")
        login = {**_tokens(body), "client_id": app["client_id"], "at": int(time.time()), "by": user}
        login.update(_identity(pid, login["access_token"], str(body.get("id_token") or "")))
        _put(pid, "login", login)
        _problem.pop(pid, None)
        _forget(pid)
        logger.info("connected provider=%s by=%s", pid, user)
    except Refused as exc:
        _problem[pid] = exc.detail
        raise


def _said(pid: str, answer: dict[str, Any]) -> str:
    """The provider's own reason, shortened."""
    code = str(answer.get("error") or "")
    text = re.sub(r"\s+", " ", str(answer.get("error_description") or code)).split(" Trace ID")[0][:300]
    if code in {"access_denied", "consent_required"}:
        return f"The sign-in was cancelled or not allowed: {text}" if text != code else "The sign-in was cancelled."
    return f"{NAMES[pid]} refused the sign-in: {text or 'no reason was given'}"


def _http(method: str, url: str, **kwargs: Any) -> httpx.Response:
    with httpx.Client(timeout=TIMEOUT) as client:
        return client.request(method, url, **kwargs)


def _exchange(pid: str, app: dict[str, str], form: dict[str, str]) -> dict[str, Any]:
    _page, url, scope = _endpoints(pid, app)
    data = {**form, "client_id": app["client_id"], "client_secret": app["client_secret"]}
    if pid == "azure":
        data["scope"] = scope
    try:
        res = _http("POST", url, data=data, headers={"Accept": "application/json"})
        body = res.json()
    except (httpx.HTTPError, ValueError):
        raise Refused(f"{NAMES[pid]} did not answer. Try again in a moment.", 502) from None
    if not isinstance(body, dict) or not body.get("access_token"):
        body = body if isinstance(body, dict) else {}
        # GitHub answers 200 with an error in the body.
        raise Refused(_said(pid, body), ended=body.get("error") in {"invalid_grant", "bad_refresh_token", "interaction_required"})
    return body


def _tokens(body: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"access_token": body["access_token"]}
    if body.get("refresh_token"):
        out["refresh_token"] = body["refresh_token"]
    # GitHub tokens have no end unless the app asks for one.
    if body.get("expires_in"):
        out["expires_at"] = int(time.time()) + int(body["expires_in"])
    return out


def _claims(id_token: str) -> dict[str, Any]:
    """The name in an ID token that came straight from the provider over TLS. Used to show who signed in, for nothing else."""
    try:
        part = id_token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:
        return {}


def _identity(pid: str, token: str, id_token: str = "") -> dict[str, Any]:
    """Who signed in and what the account can see. A sign-in the provider refuses at once is not kept."""
    headers = {"Authorization": f"Bearer {token}", "User-Agent": "ops-console", "Accept": "application/json"}
    try:
        if pid == "github":
            res = _http("GET", "https://api.github.com/user", headers=headers)
            if res.status_code >= 400:
                raise Refused(f"GitHub did not accept the token ({res.status_code}).")
            return {"account": str(res.json().get("login") or ""), "sees": [], "warning": ""}
        if pid == "azure":
            claims = _claims(id_token)
            res = _http("GET", f"{ARM}/subscriptions", params={"api-version": "2022-12-01"}, headers=headers)
            rows = (res.json().get("value") or []) if res.status_code < 400 else []
            wanted = (os.environ.get("AZURE_SUBSCRIPTION_ID") or "").strip().lower()
            warning = ""
            if not rows:
                warning = "This account sees no Azure subscription. It needs the Reader role on one."
            elif wanted and wanted not in {str(row.get("subscriptionId") or "").lower() for row in rows}:
                warning = "This account does not see the subscription this console reads. Give it the Reader role there."
            return {"account": str(claims.get("preferred_username") or claims.get("name") or ""), "sees": [str(row.get("displayName") or "") for row in rows][:20], "warning": warning}
        projects, warning = _gcp_projects(token)
        return {"account": str(_claims(id_token).get("email") or ""), "sees": projects, "warning": warning}
    except (httpx.HTTPError, ValueError):
        raise Refused(f"{NAMES[pid]} did not answer. Try again in a moment.", 502) from None


def _gcp_projects(token: str) -> tuple[list[str], str]:
    res = _http("GET", "https://cloudresourcemanager.googleapis.com/v3/projects:search", params={"pageSize": "100"}, headers={"Authorization": f"Bearer {token}"})
    if res.status_code >= 400:
        if "SERVICE_DISABLED" in res.text:
            return [], "Turn on the Cloud Resource Manager API in the Google Cloud project that holds the OAuth client, then test again."
        return [], f"Google Cloud did not list the projects ({res.status_code})."
    projects = [str(row.get("projectId") or "") for row in res.json().get("projects") or [] if row.get("state") == "ACTIVE"]
    return projects, "" if projects else "This account sees no Google Cloud project."


def access_token(pid: str) -> str:
    """A working token of the connected account, renewed when it is about to end. Empty when there is none."""
    with _lock:
        login = _get(pid, "login")
        if not login.get("access_token") or login.get("ended"):
            return ""
        left = login.get("expires_at", 0) - time.time() if login.get("expires_at") else None
        if left is None or left > SPARE_SECONDS:
            return login["access_token"]
        if time.time() < login.get("retry_at", 0):
            return login["access_token"] if left > 0 else ""
        try:
            if not login.get("refresh_token"):
                raise Refused("The sign-in has ended.", ended=True)
            fresh = _aws_renew(login) if pid == "aws" else _tokens(_exchange(pid, _app(pid), {"grant_type": "refresh_token", "refresh_token": login["refresh_token"]}))
        except Refused as exc:
            if exc.ended and left <= 0:
                _put(pid, "login", {**login, "ended": True})
                _problem[pid] = f"The {NAMES[pid]} sign-in has ended. Sign in again."
                return ""
            logger.info("connection not renewed provider=%s", pid)
            login["retry_at"] = time.time() + 60
            return login["access_token"] if left > 0 else ""
        new = {**login, **fresh}
        new.pop("retry_at", None)
        # Microsoft and Google keep the older refresh token valid, so one save a day is enough. GitHub and AWS may use each once.
        rotated = new.get("refresh_token") != login.get("refresh_token")
        if rotated and (pid in {"github", "aws"} or time.time() - login.get("saved_at", login.get("at", 0)) > 86_400):
            new["saved_at"] = int(time.time())
            _put(pid, "login", new)
        else:
            _kept[f"connector-{pid}-login"] = new
        return new["access_token"]


# AWS IAM Identity Center ------------------------------------------------------------------------------------


def _aws_client(service: str, region: str):
    """sso-oidc and sso take the token in the call. No AWS key is used or looked for."""
    import boto3
    from botocore import UNSIGNED
    from botocore.config import Config

    return boto3.client(service, region_name=region, config=Config(signature_version=UNSIGNED, connect_timeout=8, read_timeout=15, retries={"max_attempts": 2}))


def _aws_code(exc: Exception) -> str:
    return str(((getattr(exc, "response", None) or {}).get("Error") or {}).get("Code") or type(exc).__name__)


def aws_start(user: str) -> dict[str, Any]:
    place = _sso_place()
    if not place["start_url"]:
        raise Refused(_not_set_up("aws"))
    try:
        client = _aws_client("sso-oidc", place["region"])
        made = client.register_client(clientName="ops-console", clientType="public", scopes=["sso:account:access"], grantTypes=["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"])
        asked = client.start_device_authorization(clientId=made["clientId"], clientSecret=made["clientSecret"], startUrl=place["start_url"])
    except Exception as exc:
        _problem["aws"] = f"AWS did not start the sign-in ({_aws_code(exc)}). Check the access portal URL and the region."
        raise Refused(_problem["aws"], 502) from None
    _device[user] = {
        "client_id": made["clientId"], "client_secret": made["clientSecret"], "device_code": asked["deviceCode"],
        "region": place["region"], "until": time.time() + int(asked.get("expiresIn") or 600),
    }
    return {"url": asked["verificationUriComplete"], "code": asked["userCode"], "interval": int(asked.get("interval") or 5)}


def aws_poll(user: str) -> dict[str, Any]:
    """waiting until the person confirmed the code on AWS's page, then connected or choose."""
    begun = _device.get(user)
    if not begun or begun["until"] < time.time():
        _device.pop(user, None)
        raise Refused("The AWS code has expired. Start again.")
    if begun.get("login"):
        return {"state": "choose", "roles": begun["roles"]}
    try:
        body = _aws_client("sso-oidc", begun["region"]).create_token(
            clientId=begun["client_id"], clientSecret=begun["client_secret"], grantType="urn:ietf:params:oauth:grant-type:device_code", deviceCode=begun["device_code"],
        )
    except Exception as exc:
        code = _aws_code(exc)
        if code == "AuthorizationPendingException":
            return {"state": "waiting"}
        if code == "SlowDownException":
            return {"state": "waiting", "slower": True}
        _device.pop(user, None)
        _problem["aws"] = "The AWS sign-in was not allowed." if code == "AccessDeniedException" else f"AWS did not finish the sign-in ({code}). Start again."
        raise Refused(_problem["aws"]) from None
    _device.pop(user, None)
    login = {**_aws_tokens(body), "client_id": begun["client_id"], "client_secret": begun["client_secret"], "region": begun["region"], "at": int(time.time()), "by": user}
    roles = _aws_roles(login)
    if not roles:
        _problem["aws"] = "This AWS user has no account and role in IAM Identity Center. An AWS admin assigns them there."
        raise Refused(_problem["aws"])
    _problem.pop("aws", None)
    if len(roles) == 1:
        _aws_choose(login, roles[0])
        return {"state": "connected"}
    # The working connection, if there is one, stays until a role is picked.
    _device[user] = {"login": login, "roles": roles, "until": time.time() + STATE_SECONDS}
    return {"state": "choose", "roles": roles}


def _aws_tokens(body: dict[str, Any]) -> dict[str, Any]:
    out = {"access_token": body["accessToken"], "expires_at": int(time.time()) + int(body.get("expiresIn") or 3600)}
    if body.get("refreshToken"):
        out["refresh_token"] = body["refreshToken"]
    return out


def _aws_renew(login: dict[str, Any]) -> dict[str, Any]:
    try:
        return _aws_tokens(_aws_client("sso-oidc", login["region"]).create_token(clientId=login["client_id"], clientSecret=login["client_secret"], grantType="refresh_token", refreshToken=login["refresh_token"]))
    except Exception as exc:
        code = _aws_code(exc)
        raise Refused(f"AWS did not renew the sign-in ({code}).", ended=code in {"InvalidGrantException", "ExpiredTokenException", "InvalidClientException", "UnauthorizedClientException", "AccessDeniedException"}) from None


def _aws_roles(login: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    try:
        client = _aws_client("sso", login["region"])
        for page in client.get_paginator("list_accounts").paginate(accessToken=login["access_token"]):
            for account in page.get("accountList") or []:
                for found in client.get_paginator("list_account_roles").paginate(accessToken=login["access_token"], accountId=account["accountId"]):
                    out += [{"account": account["accountId"], "name": str(account.get("accountName") or ""), "role": row["roleName"]} for row in found.get("roleList") or []]
    except Exception as exc:
        raise Refused(f"AWS did not list the accounts ({_aws_code(exc)}). Start again.", 502) from None
    return out


def aws_choose(user: str, account: str, role: str) -> None:
    begun = _device.get(user) or {}
    if not begun.get("login") or begun["until"] < time.time():
        raise Refused("This AWS sign-in is older than ten minutes. Start again.")
    pick = next((row for row in begun["roles"] if row["account"] == account and row["role"] == role), None)
    if not pick:
        raise Refused("Pick one of the listed accounts and roles.")
    _aws_choose(begun["login"], pick)
    _device.pop(user, None)


def _aws_choose(login: dict[str, Any], pick: dict[str, str]) -> None:
    login = {**login, "account_id": pick["account"], "role": pick["role"], "account": f"{pick['role']} in {pick['name'] or 'account'} (••••{pick['account'][-4:]})", "sees": [], "warning": ""}
    try:
        _aws_role_keys(login, login["access_token"])
    except Refused as exc:
        _problem["aws"] = exc.detail
        raise
    _put("aws", "login", login)
    _problem.pop("aws", None)
    _forget("aws")


def _aws_role_keys(login: dict[str, Any], token: str) -> dict[str, str]:
    try:
        got = _aws_client("sso", login["region"]).get_role_credentials(roleName=login["role"], accountId=login["account_id"], accessToken=token)["roleCredentials"]
    except Exception as exc:
        raise Refused(f"AWS gave no keys for the role {login['role']} ({_aws_code(exc)}).") from None
    return {"key": got["accessKeyId"], "secret": got["secretAccessKey"], "token": got["sessionToken"]}


def aws_linked() -> bool:
    return bool(_get("aws", "login").get("role"))


def aws_keys() -> dict[str, str]:
    """state none, ok (with keys that last hours) or down (connected, but AWS gives no keys now)."""
    login = _get("aws", "login")
    if not login.get("role"):
        return {"state": "none"}
    known = {"account_id": login["account_id"], "role": login["role"]}
    token = access_token("aws")
    if not token:
        return {"state": "down", "error": "The AWS sign-in has ended. Sign in again in Settings, Integrations", **known}
    try:
        return {"state": "ok", **known, **_aws_role_keys(login, token)}
    except Refused as exc:
        return {"state": "down", "error": exc.detail.rstrip("."), **known}


def _forget(pid: str) -> None:
    """The next read uses the new account, not a login or lists of the old one."""
    if pid == "azure":
        from app.connectors import live

        live._arm_choice.clear()
    if pid != "aws":
        return
    from app.connectors import aws, aws_scan

    aws._cached.update(at=0.0, session=None)
    aws.set_inventory(None)
    aws_scan.set_cached(None)


# For the page ---------------------------------------------------------------------------------------------


def disconnect(pid: str) -> None:
    """Forget the sign-in here, and tell the provider to end it where it can."""
    login = _get(pid, "login")
    token = login.get("access_token") or ""
    try:
        if pid == "gcp" and token:
            _http("POST", "https://oauth2.googleapis.com/revoke", data={"token": login.get("refresh_token") or token})
        elif pid == "github" and token and not login.get("pasted"):
            app = _app(pid)
            _http("DELETE", f"https://api.github.com/applications/{app['client_id']}/token", auth=(app["client_id"], app["client_secret"]), json={"access_token": token})
        elif pid == "aws" and token:
            _aws_client("sso", login["region"]).logout(accessToken=token)
    except Exception as exc:
        logger.info("provider was not told about the disconnect provider=%s error=%s", pid, type(exc).__name__)
    _put(pid, "login", {})
    _problem.pop(pid, None)
    _forget(pid)


def check(pid: str) -> dict[str, Any]:
    """Test connection for an account that only a sign-in connects (Google Cloud)."""
    token = access_token(pid)
    if not token:
        return {"ok": False, "status": "disconnected", "detail": _problem.get(pid) or f"{NAMES[pid]} is not connected. Sign in on its card."}
    projects, warning = _gcp_projects(token)
    with _lock:
        login = _get(pid, "login")
        login.update(sees=projects, warning=warning)
    if warning:
        return {"ok": False, "status": "offline", "detail": warning}
    return {"ok": True, "status": "ok", "detail": f"Google Cloud reachable · {len(projects)} project{'' if len(projects) == 1 else 's'}"}


def cards() -> list[dict[str, Any]]:
    """What Settings shows for each provider. No token and no client secret is in it."""
    out = []
    for pid, name in NAMES.items():
        login, missing = _get(pid, "login"), _missing(pid)
        on = bool(login.get("access_token"))
        unsaved = _unsaved.get(f"connector-{pid}-login") if on else ""
        card: dict[str, Any] = {
            "id": pid, "name": name, "ready": not missing, "missing": _not_set_up(pid),
            "state": "ended" if on and login.get("ended") else "connected" if on else "none",
            "pasted": bool(login.get("pasted")), "account": login.get("account") or "", "sees": login.get("sees") or [], "warning": login.get("warning") or "",
            "since": login.get("at") or 0, "problem": _problem.get(pid) or "", "unsaved": unsaved or "",
        }
        if pid == "azure":
            # Not a secret: the card links to this app in the Azure portal.
            card["client_id"] = _app(pid)["client_id"]
        out.append(card)
    return out
