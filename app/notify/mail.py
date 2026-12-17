"""Amazon SES send. The API key on this vault cannot call ses:SendEmail, so SMTP is used first. Values are never logged."""

from __future__ import annotations

import logging
import os
import smtplib
from email.message import EmailMessage

from app.secrets.vault import get_cred_from_voult, load_azure_credentials

logger = logging.getLogger(__name__)

# IAM keys already stored in the vault. SMTP user and password are a different credential.
_KEY_NAMES = ("nlp-AWS-ACCESS-KEY-ID", "sw-AWS-KEY")
_SECRET_NAMES = ("nlp-AWS-ACCESS-SECRET-KEY", "sw-AWS-SECRET")
_DEFAULT_FROM = "no-reply@sproutsai.com"
_DEFAULT_REGION = "us-east-1"
_SMTP_HOST = "email-smtp.us-east-1.amazonaws.com"
_SMTP_PORT = 465


def _vault_value(names: tuple[str, ...]) -> tuple[str, str]:
    """First Key Vault value among exact names. Returns (value, secret name)."""
    load_azure_credentials()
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


def smtp_credentials() -> dict[str, str]:
    """SES SMTP user and password. Environment wins, then Key Vault. Values are not logged."""
    user = (os.environ.get("SES_SMTP_USER") or "").strip()
    password = (os.environ.get("SES_SMTP_PASSWORD") or "").strip()
    source = "environment" if user and password else ""
    if not user or not password:
        # Same secret names the product mailer uses, including the staging prefix.
        from app.secrets.vault import vault

        found_user, user_name = vault.read_vault("SES-SMTP-USER-NAME")
        found_password, _password_name = vault.read_vault("SES-SMTP-PASSWORD")
        user = (found_user or "").strip()
        password = (found_password or "").strip()
        source = user_name or ""
    return {
        "user": user,
        "password": password,
        "host": (os.environ.get("SES_SMTP_HOST") or _SMTP_HOST).strip(),
        "port": _SMTP_PORT,
        "source": source,
    }


def log_ses_status() -> None:
    """One startup line. The SMTP user and password are not included."""
    smtp = smtp_credentials()
    sender = (os.environ.get("SES_FROM") or _DEFAULT_FROM).strip()
    if smtp["user"] and smtp["password"]:
        logger.info("ses smtp ready host=%s from=%s credentials=%s", smtp["host"], sender, smtp["source"])
        return
    creds = ses_credentials()
    if creds["access_key"] and creds["secret_key"]:
        logger.info(
            "ses api ready region=%s from=%s credentials=%s",
            creds["region"],
            creds["sender"],
            creds["source"],
        )
        return
    logger.info("ses missing reason=SMTP credentials and the AWS access key are not available")


def build_message(sender: str, to: str, subject: str, text: str, html: str | None = None) -> EmailMessage:
    """Plain text always; an HTML part as multipart/alternative when given."""
    message = EmailMessage()
    message["From"] = sender
    message["To"] = to
    message["Subject"] = subject
    message.set_content(text)
    if html:
        message.add_alternative(html, subtype="html")
    return message


def _send_smtp(smtp: dict[str, str], sender: str, to: str, subject: str, text: str, html: str | None = None) -> None:
    """SES SMTP on port 465. The same host the product mailer uses."""
    message = build_message(sender, to, subject, text, html)
    try:
        with smtplib.SMTP_SSL(smtp["host"], int(smtp["port"]), timeout=20) as client:
            client.login(smtp["user"], smtp["password"])
            client.send_message(message)
    except smtplib.SMTPException:
        logger.info("mail smtp failed error=SMTPException")
        raise RuntimeError("Amazon SES did not accept the message")


def send_mail(to: str, subject: str, text: str, html: str | None = None) -> None:
    """Send one message, plain text with an optional HTML part. SMTP is used when those credentials exist."""
    sender = (os.environ.get("SES_FROM") or _DEFAULT_FROM).strip()
    smtp = smtp_credentials()
    # The IAM user in this vault cannot call ses:SendEmail. SMTP can.
    if smtp["user"] and smtp["password"] and sender:
        _send_smtp(smtp, sender, to, subject, text, html)
        return
    creds = ses_credentials()
    if not creds["access_key"] or not creds["secret_key"] or not creds["sender"]:
        raise RuntimeError("Amazon SES is not configured")
    import boto3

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
            "Body": {
                "Text": {"Data": text, "Charset": "UTF-8"},
                **({"Html": {"Data": html, "Charset": "UTF-8"}} if html else {}),
            },
        },
    )
