"""Credential lookup: Azure Key Vault first, environment fallback (D36, section 6.8).

Mirrors gpt-gateway/azure_voult.py: DefaultAzureCredential + SecretClient.get_secret.
Secret values are never logged, stored in MongoDB, or returned to the UI.
"""

from __future__ import annotations

import logging
import os
from typing import Optional

from app.config import get_settings

logger = logging.getLogger(__name__)

# Production vault used by the SproutsAI gpt-gateway backend.
DEFAULT_VAULT_URL = "https://nlp-cred.vault.azure.net/"


def get_cred_from_voult(secret_name: str) -> str:
    """Fetch a secret by name from Azure Key Vault.

    Same function name and flow as gpt-gateway/azure_voult.py so operators
    can keep using the existing vault and secret names.
    """
    if not secret_name:
        raise ValueError("secret_name is required")

    # DefaultAzureCredential walks managed identity, then service principal env vars.
    from azure.identity import DefaultAzureCredential
    from azure.keyvault.secrets import SecretClient

    settings = get_settings()
    vault_url = os.environ.get("AZURE_KEY_VAULT_URL") or settings.azure_key_vault_url or DEFAULT_VAULT_URL
    credential = DefaultAzureCredential()
    secret_client = SecretClient(vault_url=vault_url, credential=credential)
    # Retrieve the value; callers must never log it.
    return secret_client.get_secret(secret_name).value


class SecretVault:
    """Connector-facing vault: Key Vault, then environment, then in-memory test store."""

    def __init__(self) -> None:
        self._memory: dict[str, str] = {}

    def put(self, name: str, value: str) -> str:
        """Store a secret. Returns a reference only (never the value)."""
        self._memory[name] = value
        # Try Azure Key Vault when credentials exist; keep the local copy as fallback.
        try:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.secrets import SecretClient

            settings = get_settings()
            vault_url = os.environ.get("AZURE_KEY_VAULT_URL") or settings.azure_key_vault_url
            if vault_url and os.environ.get("AZURE_CLIENT_ID"):
                client = SecretClient(vault_url=vault_url, credential=DefaultAzureCredential())
                client.set_secret(name, value)
        except Exception:
            logger.info("key_vault_write_skipped ref=%s", name)
        return f"kv:{name}"

    def get(self, name_or_ref: str, env_fallback: Optional[str] = None) -> Optional[str]:
        """Resolve a secret. Never logs the value."""
        name = name_or_ref.removeprefix("kv:")

        # 1. In-memory / uploaded secrets (UI Key Vault path in tests and local).
        if name in self._memory:
            return self._memory[name]

        # 2. Azure Key Vault (gpt-gateway pattern). Skip IMDS when no service principal is configured.
        if os.environ.get("AZURE_CLIENT_ID") or os.environ.get("AZURE_TENANT_ID"):
            try:
                return get_cred_from_voult(name)
            except Exception:
                logger.info("key_vault_read_fallback ref=%s", name)

        # 3. Environment variable (section 6.8). Value is never logged.
        env_name = env_fallback or name
        return os.environ.get(env_name) or os.environ.get(name)

    def delete(self, name: str) -> None:
        self._memory.pop(name, None)

    def has(self, name: str) -> bool:
        return bool(self.get(name))


vault = SecretVault()
