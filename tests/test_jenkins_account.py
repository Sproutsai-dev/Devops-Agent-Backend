"""One Jenkins account: JENKINS_USER and its API token from the environment."""

from app.connectors import live


def _setup(monkeypatch, accepts):
    tried = []
    monkeypatch.setattr(live, "_jenkins_session", None)
    # Key Vault answers with another account for every name.
    monkeypatch.setattr(live.vault, "get", lambda name, *_: "https://jenkins.test" if name == "JENKINS_URL" else "other-account")
    monkeypatch.setattr(live, "_jenkins_accepts", lambda url, user, secret: tried.append((user, secret)) or accepts)
    monkeypatch.setenv("JENKINS_USER", "niraj")
    monkeypatch.setenv("JENKINS_ADMIN_TOKEN", "token-1")
    monkeypatch.setenv("JENKINS_STAGING_TOKEN", "token-2")
    monkeypatch.setenv("JENKINS_PASSWORD", "password-3")
    return tried


def test_uses_the_account_from_the_settings_not_key_vault(monkeypatch):
    tried = _setup(monkeypatch, "ok")
    assert live._jenkins_auth() == ("https://jenkins.test", "niraj", "token-1")
    assert tried == [("niraj", "token-1")]


def test_a_rejected_token_does_not_fall_back(monkeypatch):
    tried = _setup(monkeypatch, "denied")
    assert live._jenkins_auth() == ("https://jenkins.test", "niraj", "")
    assert tried == [("niraj", "token-1")]


def test_no_user_means_no_sign_in(monkeypatch):
    tried = _setup(monkeypatch, "ok")
    monkeypatch.delenv("JENKINS_USER")
    assert live._jenkins_auth()[2] == ""
    assert tried == []
