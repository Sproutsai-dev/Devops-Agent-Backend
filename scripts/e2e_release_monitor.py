"""End-to-end check of the release monitor: the real console runtime against this backend, with a fake Jenkins,
registry and server. Nothing real is reached. Starts a backend on 127.0.0.1:8849 (memory store, no .env read), runs
Devops-Agent-Ui/tests/release-e2e.mjs against it, and stops it. Needs node and bash.
Run: .venv/bin/python scripts/e2e_release_monitor.py"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

os.environ["OPS_ENV_FILE"] = ""
os.environ["MOCK_CONNECTORS"] = "true"
os.environ["SHADOW_MODE"] = "true"
os.environ["DECIDE_ADMIN_WRITES_NEED_APPROVAL"] = "off"  # an admin's own release starts at once; a member's waits for approval
os.environ.pop("OPS_INTERNAL_TOKEN", None)
for key in [k for k in os.environ if k.startswith(("MONGO", "AZURE_", "COSMOS"))]:
    os.environ.pop(key)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app.secrets.vault as _vault  # noqa: E402

_vault._credentials_loaded = True  # never read the real .env or keyfile here

import uvicorn  # noqa: E402
from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402

from app.decide.claude_planner import Arg, Cite, PlanOut, Step  # noqa: E402
from app.decide.providers import mock_providers, set_providers  # noqa: E402
from app.decide.service import DecisionService, set_service  # noqa: E402
from app.decide.snapshot import set_console_inventory  # noqa: E402
from app.decide.store import MemoryDocStore, set_default_store  # noqa: E402

PORT = int(os.environ.get("E2E_PORT", "8849"))  # with ONLY="words", parts of the test can run side by side


class ReleaseModel:
    """Every question here orders a release. Code then writes the steps, as it does for the real planner."""

    def with_structured_output(self, schema):
        class Runner:
            def invoke(self, messages):
                if "~/release/azure-release.sh" in str(messages[-1].content):
                    return PlanOut(intent="operation", kind="plan", reasoning="edit two files", steps=[
                        Step(tool="vm.edit_file", args=[Arg(name="machine", value="sprouts-test-db"), Arg(name="path", value=f"~/release/{name}"), Arg(name="instruction", value="as asked")],
                             targets=[Cite(kind="machine", id="machine:sprouts-test-db", confidence=100, reason="named")])
                        for name in ("azure-release.sh", "release_branch.sh")])
                return PlanOut(intent="release", kind="plan", reasoning="release order")

        return Runner()


def main():
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    set_providers(providers)
    set_console_inventory({"machines": [{"id": "sprouts-test-db", "env": "test", "role": "db", "configured": True, "key": "pem"}], "servers": []})
    set_service(DecisionService(store=store, providers=providers, model=ReleaseModel(), saver=InMemorySaver()))
    import app.main as backend
    import app.notify.mail as mail

    log = os.path.join(tempfile.mkdtemp(), "mail.jsonl")

    def record(to, subject, text, html=None):
        with open(log, "a") as out:
            out.write(json.dumps({"to": to, "subject": subject, "text": text}) + "\n")

    backend.send_mail = mail.send_mail = record  # no mail leaves this test
    app = backend.app

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=1)
            break
        except Exception:
            time.sleep(0.2)
    ui = os.path.join(os.path.dirname(ROOT), "Devops-Agent-Ui")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MONGO", "AZURE_", "AWS_", "JENKINS", "OPS_INTERNAL"))}
    env |= {"MAIL_LOG": log, "TEAM_ALERT_EMAIL": "team@example.dev", "ADMIN_NOTIFY_EMAIL": "admin-notify@example.dev"}
    env["OPS_AGENT_API_URL"] = f"http://127.0.0.1:{PORT}"
    code = subprocess.call(["node", "--no-warnings", "--import", "./tests/support/resolve-ts.mjs", "tests/release-e2e.mjs"], cwd=ui, env=env, timeout=600)
    server.should_exit = True
    thread.join(timeout=10)
    sys.exit(code)


if __name__ == "__main__":
    main()
