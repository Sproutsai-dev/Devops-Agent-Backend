"""Approval mail uses SES SMTP when those credentials exist. Values are not asserted."""

import pytest

from app.notify.mail import send_mail


def _vault(monkeypatch, stored):
    """Key Vault with these secrets. The environment holds other logins, which must never be used."""
    def read(name):
        if name not in stored:
            raise KeyError(name)
        return stored[name]

    monkeypatch.setenv("AZURE_CLIENT_ID", "app")
    for name in ("SES_SMTP_USER", "SES_SMTP_PASSWORD", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "from-the-environment")
    monkeypatch.setattr("app.notify.mail.load_azure_credentials", lambda: None)
    monkeypatch.setattr("app.secrets.vault.load_azure_credentials", lambda: None)
    monkeypatch.setattr("app.notify.mail.get_cred_from_voult", read)
    monkeypatch.setattr("app.secrets.vault.get_cred_from_voult", read)


def _ses(monkeypatch, error=""):
    calls = []

    class Client:
        def send_email(self, **message):
            if error:
                from botocore.exceptions import ClientError

                raise ClientError({"Error": {"Code": error}}, "SendEmail")
            calls[-1]["to"] = message["Destination"]["ToAddresses"]

    monkeypatch.setattr("boto3.client", lambda name, **kw: calls.append({"service": name, **kw}) or Client())
    return calls


AWS_PAIR = {"AWS-ACCESS-KEY-ID": "vault-key", "AWS-SECRET-ACCESS-KEY": "vault-secret"}


def test_without_an_smtp_login_the_aws_pair_from_key_vault_sends(monkeypatch):
    _vault(monkeypatch, AWS_PAIR)
    calls = _ses(monkeypatch)
    send_mail("dev@sproutsai.dev", "Hello", "Text")
    assert calls[0]["service"] == "ses" and calls[0]["to"] == ["dev@sproutsai.dev"]
    assert (calls[0]["aws_access_key_id"], calls[0]["aws_secret_access_key"]) == ("vault-key", "vault-secret")


def test_logins_in_the_environment_are_not_used(monkeypatch):
    _vault(monkeypatch, {})
    calls = _ses(monkeypatch)
    with pytest.raises(RuntimeError, match="not configured"):
        send_mail("dev@sproutsai.dev", "Hello", "Text")
    assert calls == []


def test_a_refused_smtp_login_falls_back_to_the_aws_pair(monkeypatch):
    _vault(monkeypatch, {**AWS_PAIR, "SES-SMTP-USER-NAME": "u", "SES-SMTP-PASSWORD": "p"})
    calls = _ses(monkeypatch)

    def refuse(*_args):
        from app.notify.mail import SmtpLoginRefused

        raise SmtpLoginRefused("no")

    monkeypatch.setattr("app.notify.mail._send_smtp", refuse)
    send_mail("dev@sproutsai.dev", "Hello", "Text")
    assert calls[0]["to"] == ["dev@sproutsai.dev"]


def test_the_reason_of_a_refusal_is_told_without_the_key(monkeypatch):
    _vault(monkeypatch, AWS_PAIR)
    _ses(monkeypatch, "AccessDenied")
    with pytest.raises(RuntimeError, match="AccessDenied") as caught:
        send_mail("dev@sproutsai.dev", "Hello", "Text")
    assert "vault-secret" not in str(caught.value)


def test_given_smtp_credentials_when_send_mail_then_uses_smtp(monkeypatch):
    _vault(monkeypatch, {"SES-SMTP-USER-NAME": "smtp-user", "SES-SMTP-PASSWORD": "smtp-pass"})
    sent: dict[str, object] = {}

    class FakeSmtp:
        def __init__(self, host, port, timeout=0):
            sent["host"] = host
            sent["port"] = port
            sent["timeout"] = timeout

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def login(self, user, password):
            sent["login"] = (user, password)

        def send_message(self, message):
            sent["to"] = message["To"]
            sent["subject"] = message["Subject"]
            sent["from"] = message["From"]

    monkeypatch.setattr("smtplib.SMTP_SSL", FakeSmtp)
    send_mail("sandeep@sproutsai.dev", "Approval needed", "Please approve this action.")
    assert sent["host"] == "email-smtp.us-east-1.amazonaws.com"
    assert sent["port"] == 465
    assert sent["to"] == "sandeep@sproutsai.dev"
    assert sent["subject"] == "Approval needed"
    assert sent["from"] == "no-reply@sproutsai.com"
    assert sent["login"] == ("smtp-user", "smtp-pass")


def test_given_no_mail_credentials_when_send_mail_then_raises(monkeypatch):
    monkeypatch.setattr(
        "app.notify.mail.smtp_credentials",
        lambda: {"user": "", "password": "", "host": "email-smtp.us-east-1.amazonaws.com", "port": 465, "source": ""},
    )
    monkeypatch.setattr(
        "app.notify.mail.ses_credentials",
        lambda: {"access_key": "", "secret_key": "", "region": "us-east-1", "sender": "no-reply@sproutsai.com", "source": ""},
    )
    with pytest.raises(RuntimeError, match="not configured"):
        send_mail("sandeep@sproutsai.dev", "Approval needed", "Please approve this action.")


def test_given_smtp_rejects_when_send_mail_then_raises_without_the_password(monkeypatch):
    import smtplib

    _vault(monkeypatch, {"SES-SMTP-USER-NAME": "smtp-user", "SES-SMTP-PASSWORD": "smtp-pass"})

    class Rejected:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def login(self, *_args):
            raise smtplib.SMTPAuthenticationError(535, b"auth failed")

        def send_message(self, _message):
            raise AssertionError("message was sent")

    monkeypatch.setattr("smtplib.SMTP_SSL", Rejected)
    with pytest.raises(RuntimeError, match="did not accept") as caught:
        send_mail("sandeep@sproutsai.dev", "Approval needed", "Please approve this action.")
    assert "smtp-pass" not in str(caught.value)
