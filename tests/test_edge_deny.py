import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "edge-collector"))
from collector import denied


def test_denied_paths():
    assert denied("/home/foo/.ssh/id_rsa")
    assert denied("/etc/shadow")
    assert denied("app.pem")
    assert denied("service-key.json")
    assert denied(".env")
    assert not denied("/var/log/syslog")
    assert not denied("/tmp/app.log")
