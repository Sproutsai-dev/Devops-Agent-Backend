"""The sub-agent's deny list. It lives in Devops-Sub-Agent/agent.py beside this repository."""

import importlib.util
from pathlib import Path

import pytest

_AGENT = Path(__file__).resolve().parents[2] / "Devops-Sub-Agent" / "agent.py"

if not _AGENT.is_file():
    pytest.skip("Devops-Sub-Agent is not checked out beside this repository", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("sub_agent", _AGENT)
sub_agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sub_agent)
denied = sub_agent.denied


def test_denied_paths():
    assert denied("/home/foo/.ssh/id_rsa")
    assert denied("/etc/shadow")
    assert denied("app.pem")
    assert denied("service-key.json")
    assert denied(".env")
    assert not denied("/var/log/syslog")
    assert not denied("/tmp/app.log")
