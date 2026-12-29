"""Amazon SES send. The SMTP login goes first, then the AWS key pair. Both come from Key Vault only. Values are never logged."""

from __future__ import annotations

import logging
import os
import smtplib
from email.message import EmailMessage

from app.secrets.vault import get_cred_from_voult, load_azure_credentials

logger = logging.getLogger(__name__)

# Every login comes from Key Vault only. The environment is not read, so an old key there is never used.
_KEY_NAME = "AWS-ACCESS-KEY-ID"
_SECRET_NAME = "AWS-SECRET-ACCESS-KEY"
_DEFAULT_FROM = "no-reply@sproutsai.com"
_DEFAULT_REGION = "us-east-1"
_SMTP_HOST = "email-smtp.us-east-1.amazonaws.com"
_SMTP_PORT = 465


def _vault_value(name: str) -> str:
    """One Key Vault value by its exact name, or an empty text."""
    load_azure_credentials()
    if not (os.environ.get("AZURE_CLIENT_ID") or os.environ.get("AZURE_TENANT_ID")):
        return ""
    try:
        return (get_cred_from_voult(name) or "").strip()
    except Exception as exc:
        logger.info("mail vault secret unavailable name=%s error=%s", name, type(exc).__name__)
        return ""


def ses_credentials() -> dict[str, str]:
    """AWS key pair for the SES API, from Key Vault. Values are not logged."""
    access_key = _vault_value(_KEY_NAME)
    secret_key = _vault_value(_SECRET_NAME) if access_key else ""
    return {
        "access_key": access_key,
        "secret_key": secret_key,
        "region": (os.environ.get("AWS_REGION") or _DEFAULT_REGION).strip(),
        "sender": (os.environ.get("SES_FROM") or _DEFAULT_FROM).strip(),
        "source": f"Key Vault {_KEY_NAME}" if access_key and secret_key else "",
    }


def smtp_credentials() -> dict[str, str]:
    """SES SMTP user and password, from Key Vault. Values are not logged."""
    # Same secret names the product mailer uses, including the staging prefix.
    from app.secrets.vault import vault

    user, user_name = vault.read_vault("SES-SMTP-USER-NAME")
    password, _password_name = vault.read_vault("SES-SMTP-PASSWORD") if user else ("", "")
    return {
        "user": (user or "").strip(),
        "password": (password or "").strip(),
        "host": (os.environ.get("SES_SMTP_HOST") or _SMTP_HOST).strip(),
        "port": _SMTP_PORT,
        "source": f"Key Vault {user_name}" if user and password else "",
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
    logger.info("ses missing reason=neither SES-SMTP-USER-NAME / SES-SMTP-PASSWORD nor %s / %s is in Key Vault", _KEY_NAME, _SECRET_NAME)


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


class SmtpLoginRefused(RuntimeError):
    """The login failed, so nothing was sent and the AWS key pair can still be tried."""


def _send_smtp(smtp: dict[str, str], sender: str, to: str, subject: str, text: str, html: str | None = None) -> None:
    """SES SMTP on port 465. The same host the product mailer uses."""
    message = build_message(sender, to, subject, text, html)
    try:
        with smtplib.SMTP_SSL(smtp["host"], int(smtp["port"]), timeout=20) as client:
            client.login(smtp["user"], smtp["password"])
            client.send_message(message)
    except smtplib.SMTPAuthenticationError:
        logger.info("mail smtp failed error=SMTPAuthenticationError")
        raise SmtpLoginRefused("Amazon SES did not accept the SMTP login")
    except smtplib.SMTPException:
        logger.info("mail smtp failed error=SMTPException")
        raise RuntimeError("Amazon SES did not accept the message")


def send_mail(to: str, subject: str, text: str, html: str | None = None) -> None:
    """Send one message, plain text with an optional HTML part. SMTP is used when those credentials exist."""
    sender = (os.environ.get("SES_FROM") or _DEFAULT_FROM).strip()
    smtp = smtp_credentials()
    refused: SmtpLoginRefused | None = None
    if smtp["user"] and smtp["password"] and sender:
        try:
            _send_smtp(smtp, sender, to, subject, text, html)
            return
        except SmtpLoginRefused as exc:
            refused = exc
    creds = ses_credentials()
    if not creds["access_key"] or not creds["secret_key"] or not creds["sender"]:
        raise refused or RuntimeError("Amazon SES is not configured")
    import boto3
    from botocore.exceptions import ClientError

    client = boto3.client(
        "ses",
        region_name=creds["region"],
        aws_access_key_id=creds["access_key"],
        aws_secret_access_key=creds["secret_key"],
    )
    try:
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
    except ClientError as exc:
        # The code says why: AccessDenied (the user may not send), MessageRejected (the sender address is not verified).
        code = str(exc.response.get("Error", {}).get("Code") or "ClientError")
        logger.info("mail ses api failed error=%s", code)
        raise RuntimeError(f"Amazon SES did not accept the message ({code})")
