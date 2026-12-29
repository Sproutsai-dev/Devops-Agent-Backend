"""With no AWS keys in the environment, both come from Key Vault."""

import pytest

from app.connectors import aws


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in ("AWS_OPS_PROFILE", "AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_OPS_ACCESS_KEY_ID", "AWS_OPS_SECRET_ACCESS_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_ALLOW_IN_TESTS", "1")
    monkeypatch.setattr(aws, "_cached", {"at": 0.0, "session": None, "source": "", "error": ""})


def _keys(monkeypatch, stored):
    monkeypatch.setattr(aws, "_vault", lambda name: stored.get(name, ""))
    made = aws.session(force=True)
    found = made.get_credentials() if made else None
    return (found.access_key, found.secret_key) if found else None


def test_both_keys_come_from_key_vault(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "x")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "y")
    assert _keys(monkeypatch, {"aws-access-key-id": "a", "aws-secret-access-key": "b"}) == ("a", "b")


def test_nothing_stored_means_not_connected(monkeypatch):
    assert _keys(monkeypatch, {}) is None
