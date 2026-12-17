"""Approval mail uses SES SMTP when those credentials exist. Values are not asserted."""

import pytest

from app.notify.mail import send_mail


def test_given_smtp_credentials_when_send_mail_then_uses_smtp(monkeypatch):
    monkeypatch.setenv("SES_SMTP_USER", "smtp-user")
    monkeypatch.setenv("SES_SMTP_PASSWORD", "smtp-pass")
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

    monkeypatch.setenv("SES_SMTP_USER", "smtp-user")
    monkeypatch.setenv("SES_SMTP_PASSWORD", "smtp-pass")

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
