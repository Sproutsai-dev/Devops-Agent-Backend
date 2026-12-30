"""Credential lookup: Azure Key Vault first, environment fallback (D36, section 6.8).

Mirrors gpt-gateway/azure_voult.py: DefaultAzureCredential + SecretClient.get_secret.
Secret values are never logged, stored in MongoDB, or returned to the UI.
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Callable, Optional

from app.config import ROOT, get_settings

logger = logging.getLogger(__name__)

# Production vault used by the SproutsAI gpt-gateway backend.
DEFAULT_VAULT_URL = "https://nlp-cred.vault.azure.net/"

# Filled once. Secret values are never logged.
_credentials_loaded = False


def load_azure_credentials() -> None:
    """Make the service principal visible to DefaultAzureCredential.

    Settings reads .env but does not copy those keys into the process environment,
    and nothing was reading keyfile.json. This fills only the keys that are still empty.
    """
    global _credentials_loaded
    if _credentials_loaded:
        return
    _credentials_loaded = True
    # Logic block: .env first, then keyfile.json for any of the three that are still blank.
    try:
        from dotenv import load_dotenv

        load_dotenv(ROOT / ".env")
    except Exception as exc:
        logger.info("keyvault dotenv skipped error=%s", type(exc).__name__)
    needed = ("AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_TENANT_ID")
    if all(os.environ.get(name) for name in needed):
        logger.info("keyvault credentials ready source=environment")
        return
    if _keyfile_path() is None:
        logger.info("keyvault credentials missing reason=azure env is incomplete and keyfile.json was not found")
        return
    for key, text in _keyfile_identity().items():
        if not os.environ.get(key) and text:
            os.environ[key] = text
    if all(os.environ.get(name) for name in needed):
        logger.info("keyvault credentials ready source=keyfile")
    else:
        logger.info("keyvault credentials incomplete source=keyfile")


def _keyfile_path() -> Optional[Path]:
    """The configured path when that file exists, otherwise keyfile.json next to the app."""
    configured = (os.environ.get("AZURE_KEYFILE_PATH") or "").strip()
    candidates: list[Path] = []
    if configured:
        candidates.append(Path(configured))
    candidates.append(ROOT / "keyfile.json")
    for path in candidates:
        if path.is_file():
            return path
    return None


def _keyfile_identity() -> dict[str, str]:
    """The app registration in the keyfile, or empty. Values are not logged."""
    path = _keyfile_path()
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text())
    except Exception as exc:
        logger.info("keyvault keyfile unreadable error=%s", type(exc).__name__)
        return {}
    if not isinstance(data, dict):
        logger.info("keyvault keyfile unreadable error=not-an-object")
        return {}
    return {
        "AZURE_CLIENT_ID": str(data.get("appId") or data.get("clientId") or data.get("client_id") or "").strip(),
        "AZURE_CLIENT_SECRET": str(data.get("password") or data.get("clientSecret") or data.get("client_secret") or "").strip(),
        "AZURE_TENANT_ID": str(data.get("tenant") or data.get("tenantId") or data.get("tenant_id") or "").strip(),
    }


def _vault_url() -> str:
    return os.environ.get("AZURE_KEY_VAULT_URL") or get_settings().azure_key_vault_url or DEFAULT_VAULT_URL


def _identities() -> list[tuple[str, Any]]:
    """The logins that may read the vault, in order: the environment, then the keyfile when it holds another app."""
    from azure.identity import ClientSecretCredential, DefaultAzureCredential

    found: list[tuple[str, Any]] = [("environment", DefaultAzureCredential())]
    keyfile = _keyfile_identity()
    if all(keyfile.values()) and keyfile and keyfile["AZURE_CLIENT_ID"] != (os.environ.get("AZURE_CLIENT_ID") or "").strip():
        found.append(("keyfile", ClientSecretCredential(keyfile["AZURE_TENANT_ID"], keyfile["AZURE_CLIENT_ID"], keyfile["AZURE_CLIENT_SECRET"])))
    return found


# One client for each login, kept for the process. The login that worked last goes first.
_clients: list[tuple[str, Any]] = []
_clients_for = ""
# Why Azure last refused every login, in words for the log. Empty after an answer.
_refusal = ""


def vault_clients() -> list[tuple[str, Any]]:
    """One client for each login, the login that answered last first."""
    global _clients, _clients_for
    from azure.keyvault.secrets import SecretClient

    url = _vault_url()
    if not _clients or _clients_for != url:
        _clients = [(source, SecretClient(vault_url=url, credential=credential)) for source, credential in _identities()]
        _clients_for = url
    return list(_clients)


def _ask_vault(call: Callable[[Any], Any]) -> Any:
    """Run one Key Vault call with the first login Azure accepts. A secret that does not exist is an answer, not a refusal."""
    global _refusal
    from azure.core.exceptions import AzureError, ResourceNotFoundError

    url = _vault_url()
    refusals: list[str] = []
    last: Exception | None = None
    for entry in vault_clients():
        source, client = entry
        try:
            answer = call(client)
        except ResourceNotFoundError:
            _refusal = ""
            _prefer(entry)
            raise
        except AzureError as exc:
            refusals.append(f"login from the {source}: {_why(exc)}")
            last = exc
            continue
        _refusal = ""
        _prefer(entry)
        return answer
    text = "; ".join(refusals)
    if text != _refusal:
        logger.info("keyvault refused url=%s %s", url, text)
    _refusal = text
    raise last or RuntimeError("Key Vault has no login")


def _prefer(entry: tuple[str, Any]) -> None:
    global _clients
    if _clients and _clients[0] is not entry and entry in _clients:
        logger.info("keyvault login source=%s", entry[0])
        _clients = [entry, *[item for item in _clients if item is not entry]]


def refusal() -> str:
    """Why Key Vault could not be read, or empty when it answered."""
    return _refusal


_REASONS = {
    "ServiceRequestError": "the vault could not be reached from this server",
    "ForbiddenByFirewall": "the vault's network rules do not allow this server's address",
    "ForbiddenByConnection": "the vault does not accept connections from public networks",
    "ForbiddenByRbac": "this app has no role to read secrets (Key Vault Secrets User)",
    "ForbiddenByPolicy": "this app has no Get and List permission in the vault's access policies",
}


def _why(exc: Exception) -> str:
    """Azure's status, its reason code and the address it saw. The full message is left out."""
    status = getattr(exc, "status_code", None)
    error = getattr(exc, "error", None)
    inner = getattr(error, "innererror", None) or {}
    code = str((inner.get("code") if isinstance(inner, dict) else "") or getattr(error, "code", "") or "")
    message = str(getattr(exc, "message", "") or exc)
    if not code:
        hit = re.search(r"AADSTS\d+|ForbiddenBy\w+", message)
        code = hit.group(0) if hit else type(exc).__name__
    address = re.search(r"[Cc]lient address:?\s*([0-9a-fA-F.:]*[0-9a-fA-F])", message)
    parts = [f"HTTP {status}" if status else "", code, _REASONS.get(code, ""), f"address {address.group(1)}" if address else ""]
    return ", ".join(part for part in parts if part)


def get_cred_from_voult(secret_name: str) -> str:
    """Fetch a secret by name from Azure Key Vault.

    Same function name and flow as gpt-gateway/azure_voult.py so operators
    can keep using the existing vault and secret names.
    """
    if not secret_name:
        raise ValueError("secret_name is required")

    # Retrieve the value; callers must never log it.
    return _ask_vault(lambda client: client.get_secret(secret_name).value)


class SecretVault:
    """Connector-facing vault: Key Vault, then environment, then in-memory test store."""

    def __init__(self) -> None:
        self._memory: dict[str, str] = {}

    def put(self, name: str, value: str) -> str:
        """Store a secret. Returns a reference only (never the value)."""
        self._memory[name] = value
        # Try Azure Key Vault when credentials exist; keep the local copy as fallback.
        try:
            if (os.environ.get("AZURE_KEY_VAULT_URL") or get_settings().azure_key_vault_url) and os.environ.get("AZURE_CLIENT_ID"):
                _ask_vault(lambda client: client.set_secret(name, value))
        except Exception:
            logger.info("key_vault_write_skipped ref=%s", name)
        return f"kv:{name}"

    def get(self, name_or_ref: str, env_fallback: Optional[str] = None) -> Optional[str]:
        """Resolve a secret. Never logs the value."""
        name = name_or_ref.removeprefix("kv:")

        # 1. In-memory / uploaded secrets (UI Key Vault path in tests and local).
        if name in self._memory:
            return self._memory[name]

        # 2. Azure Key Vault. Try the exact name, then the staging/prod aliases. Never log the value.
        found, _secret_name = self.read_vault(name)
        if found:
            return found
        if os.environ.get("AZURE_CLIENT_ID") or os.environ.get("AZURE_TENANT_ID"):
            logger.info("key_vault_read_fallback ref=%s", name)

        # 3. Environment variable (section 6.8). Value is never logged.
        env_name = env_fallback or name
        return os.environ.get(env_name) or os.environ.get(name)

    def delete(self, name: str) -> None:
        self._memory.pop(name, None)

    def read_vault(self, logical_name: str) -> tuple[Optional[str], Optional[str]]:
        """Return (value, vault secret name) from Key Vault only. Environment is not consulted."""
        load_azure_credentials()
        if not (os.environ.get("AZURE_CLIENT_ID") or os.environ.get("AZURE_TENANT_ID")):
            return None, None
        # Alias order matches the console: the first name that exists is the one we keep.
        for candidate in _candidate_names(logical_name):
            try:
                value = get_cred_from_voult(candidate)
            except Exception:
                continue
            if value:
                return value, candidate
        return None, None

    def has(self, name: str) -> bool:
        return bool(self.get(name))


vault = SecretVault()

# Names this process expects. The log compares these to Key Vault; values are never included.
EXPECTED_SECRETS = (
    "MONGODB",
    "GITHUB_TOKEN",
    "JENKINS_URL",
    "PROMETHEUS_URL",
    "GRAFANA_METRICS_URL",
    "GRAFANA_METRICS_USER",
    "GRAFANA_METRICS_PASSWORD",
    "GRAFANA_LOGS_URL",
    "GRAFANA_LOGS_USER",
    "GRAFANA_LOGS_PASSWORD",
    "AZURE_SUBSCRIPTION_ID",
    "AZURE_ACR_NAME",
    "AZURE_ACR_RESOURCE_GROUP",
    "VM_TEST_HOST",
    "VM_TEST_USER",
    "LLM_HOSTED_BASE_URL",
    "LLM_HOSTED_MODEL",
    "IDRIVE_E2_ACCESS_KEY",
    "IDRIVE_E2_SECRET_KEY",
    "IDRIVE_E2_ENDPOINT",
)


def _candidate_names(logical_name: str) -> list[str]:
    """Vault name variants for one logical key. Staging and prod use different prefixes."""
    hyphen = logical_name.replace("_", "-")
    env = (os.environ.get("OPS_ENV") or "staging").lower()
    aliases = {
        "MONGODB": ["nlp-prod-SW-MONGODB", "nlp-prod-MONGODB"] if env.startswith("prod") else ["sw-staging-MONGODB", "nlp-staging-SW-MONGODB", "nlp-staging-MONGODB"],
        "GITHUB_TOKEN": ["nlp-GITHUB-TOKEN"],
    }
    prefixed = (
        [f"nlp-prod-{hyphen}", f"nlp-prod-SW-{hyphen}", f"sw-prod-{hyphen}"]
        if env.startswith("prod")
        else [f"sw-staging-{hyphen}", f"nlp-staging-{hyphen}", f"sw-{hyphen}"]
    )
    # Order matches the console: known aliases, then env prefix, then the plain name.
    seen: list[str] = []
    for name in [*aliases.get(logical_name, []), *prefixed, hyphen, logical_name]:
        if name not in seen:
            seen.append(name)
    return seen


def _match_loaded(logical_name: str, present: dict[str, str]) -> Optional[str]:
    """Return the vault secret name that satisfies this logical key, if one is enabled.

    Candidates are checked in alias order, so the name logged is the one the console would read first.
    """
    by_lower = {lowered: stored for stored, lowered in present.items()}
    for candidate in _candidate_names(logical_name):
        hit = by_lower.get(candidate.lower())
        if hit:
            return hit
    return None


def log_keyvault_inventory() -> None:
    """Log which Key Vault secret names are present and which expected names are missing.

    Secret values are never written. A name that exists only in the environment is
    reported as missing from Key Vault, with a note that an env fallback is set.
    """
    load_azure_credentials()
    vault_url = _vault_url()
    # No service principal means the vault cannot be listed. Say so and stop.
    if not (os.environ.get("AZURE_CLIENT_ID") and os.environ.get("AZURE_TENANT_ID") and os.environ.get("AZURE_CLIENT_SECRET")):
        logger.info("keyvault unavailable url=%s reason=azure credentials are not in the environment", vault_url)
        return

    try:
        # list_properties_of_secrets returns names and metadata, never the secret value.
        present: dict[str, str] = {}
        disabled: list[str] = []
        for item in _ask_vault(lambda client: list(client.list_properties_of_secrets())):
            if not item.name:
                continue
            if item.enabled is False:
                disabled.append(item.name)
                continue
            present[item.name] = item.name.lower()
    except Exception as exc:
        logger.info("keyvault list failed url=%s error=%s. Secrets are still read one by one.", vault_url, type(exc).__name__)
        return

    # Count only. The vault holds unrelated product secrets, so their names are not printed.
    logger.info("keyvault url=%s secrets_in_vault=%s disabled=%s", vault_url, len(present), len(disabled))

    loaded: list[str] = []
    missing: list[str] = []
    for logical in EXPECTED_SECRETS:
        # Match the logical key against aliases and prefixed vault names.
        hit = _match_loaded(logical, present)
        if hit:
            loaded.append(logical)
            logger.info("keyvault key loaded name=%s vault_secret=%s", logical, hit)
            continue
        missing.append(logical)
        # An environment fallback is not a Key Vault hit. Record that it exists, not its value.
        env_set = bool((os.environ.get(logical) or "").strip())
        logger.info(
            "keyvault key missing name=%s env_fallback=%s",
            logical,
            "set" if env_set else "absent",
        )
    logger.info("keyvault summary loaded=%s missing=%s", len(loaded), len(missing))
