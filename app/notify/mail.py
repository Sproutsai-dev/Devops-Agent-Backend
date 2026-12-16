"""Amazon SES API send. SMTP secrets are not read. Key values are never logged."""

from __future__ import annotations

import logging
import os

from app.secrets.vault import get_cred_from_voult

logger = logging.getLogger(__name__)

# IAM keys already stored in the vault. SMTP user and password are a different credential.
_KEY_NAMES = ("nlp-AWS-ACCESS-KEY-ID", "sw-AWS-KEY")
_SECRET_NAMES = ("nlp-AWS-ACCESS-SECRET-KEY", "sw-AWS-SECRET")
_DEFAULT_FROM = "no-reply@sproutsai.com"
_DEFAULT_REGION = "us-east-1"


def _vault_value(names: tuple[str, ...]) -> tuple[str, str]:
    """First Key Vault value among exact names. Returns (value, secret name)."""
    if not (os.environ.get("AZURE_CLIENT_ID") or os.environ.get("AZURE_TENANT_ID")):
        return "", ""
    for name in names:
        try:
            value = get_cred_from_voult(name) or ""
        except Exception:
            continue
        if value.strip():
            return value.strip(), name
    return "", ""


def ses_credentials() -> dict[str, str]:
    """AWS key pair for the SES API. Environment wins, then Key Vault. Values are not logged."""
    access_key = (os.environ.get("AWS_ACCESS_KEY_ID") or "").strip()
    secret_key = (os.environ.get("AWS_SECRET_ACCESS_KEY") or "").strip()
    source = "environment" if access_key and secret_key else ""
    if not access_key or not secret_key:
        access_key, key_name = _vault_value(_KEY_NAMES)
        secret_key, _secret_name = _vault_value(_SECRET_NAMES)
        source = key_name if access_key and secret_key else ""
    return {
        "access_key": access_key,
        "secret_key": secret_key,
        "region": (os.environ.get("AWS_REGION") or _DEFAULT_REGION).strip(),
        "sender": (os.environ.get("SES_FROM") or _DEFAULT_FROM).strip(),
        "source": source,
    }


def log_ses_status() -> None:
    """One startup line. SMTP host, user, password, from, and port are not checked."""
    creds = ses_credentials()
    if creds["access_key"] and creds["secret_key"]:
        logger.info(
            "ses ready region=%s from=%s credentials=%s",
            creds["region"],
            creds["sender"],
            creds["source"],
        )
        return
    logger.info("ses missing reason=AWS access key is not in the environment or Key Vault")


def send_mail(to: str, subject: str, text: str) -> None:
    """Send one plain-text message with the SES API. Raises when SES is not configured."""
    creds = ses_credentials()
    if not creds["access_key"] or not creds["secret_key"] or not creds["sender"]:
        raise RuntimeError("Amazon SES is not configured")
    import boto3

    # The SES API uses the IAM key. It does not use the SMTP username or password.
    client = boto3.client(
        "ses",
        region_name=creds["region"],
        aws_access_key_id=creds["access_key"],
        aws_secret_access_key=creds["secret_key"],
    )
    client.send_email(
        Source=creds["sender"],
        Destination={"ToAddresses": [to]},
        Message={
            "Subject": {"Data": subject, "Charset": "UTF-8"},
            "Body": {"Text": {"Data": text, "Charset": "UTF-8"}},
        },
    )
