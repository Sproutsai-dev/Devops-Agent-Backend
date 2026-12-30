"""Create a Key Vault secret under a name an admin chose (Settings, Key Vault).

SecretVault.put keeps a value in memory when Key Vault refuses it. Here nothing is kept: the secret is in the vault, or
the caller is told why it is not. Values are never logged or returned.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any
from urllib.parse import urlparse

from app.secrets import vault as store

logger = logging.getLogger(__name__)

# Azure's limits: https://learn.microsoft.com/azure/key-vault/secrets/about-secrets
_NAME = re.compile(r"[A-Za-z0-9-]{1,127}")
MAX_BYTES = 25 * 1024

# Names this agent reads besides store.EXPECTED_SECRETS. A new version of one would change what the agent signs in with.
_ALSO_READ = (
    "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_TENANT_ID", "AZURE_OAUTH_TOKEN",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_READONLY_ACCESS_KEY_ID", "AWS_READONLY_SECRET_ACCESS_KEY",
    "SES_SMTP_USER_NAME", "SES_SMTP_PASSWORD", "AWS_SES_SENDER",
    "GRAFANA_TOKEN", "GRAFANA_URL", "GRAFANA_USER", "GRAFANA_PASSWORD", "JENKINS_ADMIN_TOKEN", "VM_SSH_USER",
    "HOSTED_LLM_BASE_URL", "HOSTED_LLM_MODEL", "LLM_PRIMARY",
)
_SECRET_NAME_SETTINGS = (
    "AWS_ACCESS_KEY_SECRET_NAME", "AWS_SECRET_KEY_SECRET_NAME", "AWS_READONLY_KEY_SECRET_NAME", "AWS_READONLY_SECRET_SECRET_NAME",
)
# GITHUB-CLIENT-ID and the other sign-in values of app/connect/accounts.py are left out on purpose: this page is where an admin saves them.
# The prefixes of store._candidate_names, for every environment: sw-staging-, nlp-prod-SW-, nlp-, ...
_PREFIX = re.compile(r"^(?:(?:NLP|SW)-)?(?:(?:STAGING|PROD|LOCAL)-)?(?:SW-)?")


class SecretRefused(Exception):
    """Why the secret was not saved, in words for the admin. status is the HTTP status to answer with."""

    def __init__(self, status: int, detail: str, exists: bool = False) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.exists = exists


def vault_name() -> str:
    return (urlparse(store._vault_url()).hostname or "").split(".")[0]


def _plain(name: str) -> str:
    return _PREFIX.sub("", name.upper().replace("_", "-"))


def used_by_the_agent(name: str) -> bool:
    configured = [os.environ.get(setting) or "" for setting in _SECRET_NAME_SETTINGS]
    if name.lower() in {item.lower() for item in configured if item}:
        return True
    return name.lower().startswith("connector-") or _plain(name) in {_plain(item) for item in (*store.EXPECTED_SECRETS, *_ALSO_READ)}


def create_secret(name: str, value: str, replace: bool = False) -> dict[str, Any]:
    """Save the secret. An existing name is refused unless replace is set; Key Vault then keeps the old version."""
    name = name.strip()
    if not _NAME.fullmatch(name):
        raise SecretRefused(400, "A Key Vault name has 1 to 127 letters, digits and hyphens. Spaces, dots and underscores are not allowed.")
    if not value.strip():
        raise SecretRefused(400, "Enter a value.")
    if len(value.encode()) > MAX_BYTES:
        raise SecretRefused(400, "The value is larger than 25 KB, the most Key Vault accepts.")
    if used_by_the_agent(name):
        raise SecretRefused(409, f"{name} is a name this agent reads for its own sign-ins, so it cannot be saved here. Choose another name, or change it in the Azure portal.")

    from azure.core.exceptions import AzureError, ResourceNotFoundError

    store.load_azure_credentials()
    vault = vault_name()
    refusals: list[str] = []
    for source, client in store.vault_clients():
        try:
            # Reads names and dates only, not the value. Azure answers a missing name with an empty list or a 404.
            try:
                exists = next(iter(client.list_properties_of_secret_versions(name)), None) is not None
            except ResourceNotFoundError:
                exists = False
            if exists and not replace:
                raise SecretRefused(409, f"{name} already exists in {vault}.", exists=True)
            client.set_secret(name, value)
        except AzureError as exc:
            status = getattr(exc, "status_code", None)
            if status == 409:
                raise SecretRefused(409, f"{name} was deleted from {vault} and Azure still holds the name. Recover or purge it in the Azure portal, or choose another name.") from None
            reason = _why_not_written(exc)
            logger.info("keyvault write refused vault=%s name=%s login=%s %s", vault, name, source, reason)
            refusals.append(f"The login from the {source} was refused: {reason}.")
            continue
        logger.info("keyvault secret saved vault=%s name=%s replaced=%s", vault, name, exists)
        return {"name": name, "vault": vault, "replaced": exists}
    raise SecretRefused(502, f"{name} was not saved in {vault}. " + (" ".join(refusals) or "This server has no Azure login."))


def _why_not_written(exc: Exception) -> str:
    why = store._why(exc)
    if "ForbiddenByRbac" in why:
        return why.replace(store._REASONS["ForbiddenByRbac"], "this app may not write secrets, it needs the role Key Vault Secrets Officer on this vault")
    if "ForbiddenByPolicy" in why:
        return why.replace(store._REASONS["ForbiddenByPolicy"], "this app needs the Set and List permissions in the vault's access policies")
    return why
