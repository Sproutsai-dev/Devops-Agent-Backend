"""End-to-end check of the operation engine: the real console runtime against this backend, with a fake planner and
live writes off. Nothing reaches a server, Azure, AWS or Jenkins. Starts a backend on 127.0.0.1:8848 (memory store,
no .env read), runs Devops-Agent-Ui/tests/ops-engine.mjs against it, and stops it.
Run: .venv/bin/python scripts/e2e_ops_engine.py"""
import os
import subprocess
import sys
import threading
import time
import urllib.request

os.environ["OPS_ENV_FILE"] = ""
os.environ["MOCK_CONNECTORS"] = "true"
os.environ["SHADOW_MODE"] = "true"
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

PORT = 8848
M = "sprouts-test-app"


def step(tool, cite=True, confidence=100, unsure="", **args):
    return Step(tool=tool, args=[Arg(name=k, value=str(v)) for k, v in args.items()],
                targets=[Cite(kind="machine", id=f"machine:{M}", confidence=100, reason="named")] if cite else [], confidence=confidence, unsure=unsure)


PLANS = {
    "increase swap": PlanOut(intent="operation", kind="plan", reasoning="swap", steps=[
        step("vm.ssh", machine=M, command="sudo fallocate -l 4G /swapfile2", confidence=75, unsure="I assumed a new file /swapfile2; is there a swap file already?"),
    ]),
    "restart nginx": PlanOut(intent="operation", kind="plan", reasoning="restart", steps=[step("vm.ssh", machine=M, command="sudo systemctl restart nginx")]),
    "e2e dns": PlanOut(intent="operation", kind="plan", reasoning="dns", steps=[
        step("nginx.site", machine=M, domain="ops-e2e-abort.example.com", upstream="http://127.0.0.1:8080", conf_path="/etc/nginx/sites-available/default", action="add"),
        step("dns.check", cite=False, name="ops-e2e-abort.example.com", expect="203.0.113.9", wait_seconds="25"),
        step("vm.cron", machine=M, name="e2e-renew", schedule="0 3 * * *", user="ubuntu", script="#!/bin/bash\necho renew", action="install"),
    ]),
    "e2e azure vm": PlanOut(intent="operation", kind="plan", reasoning="vm", steps=[
        step("az.call", cite=False, command="az vm create -g sprouts-e2e -n e2e-vm --image Ubuntu2204 --size Standard_B1s"),
        step("aws.call", cite=False, service="ses", operation="send_email", region="us-east-1", params='{"Source":"a@example.com","Destination":{"ToAddresses":["b@example.com"]},"Message":{"Subject":{"Data":"x"},"Body":{"Text":{"Data":"y"}}}}'),
    ]),
    "e2e drift": PlanOut(intent="operation", kind="plan", reasoning="drift", steps=[
        step("nginx.site", machine=M, domain="ops-e2e-drift.example.com", upstream="http://127.0.0.1:9090", conf_path="/etc/nginx/conf.d/drift.conf", action="add"),
    ]),
}


class KeyedModel:
    """Answers each question with the plan whose key it contains."""

    def with_structured_output(self, schema):
        class Runner:
            def invoke(self, messages):
                # The question is in the last human message (the system prompt and snapshot come first).
                for message in reversed(messages):
                    text = str(getattr(message, "content", message)).lower()
                    for key, plan in PLANS.items():
                        if key in text:
                            return plan
                return PlanOut(intent="reply", kind="reply", reply="(no fake plan)", reasoning="none")

        return Runner()


def main():
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    set_providers(providers)
    set_console_inventory({"machines": [{"id": M, "env": "test", "role": "app", "configured": True, "key": "pem", "azure": {"name": "sprouts-test-vm", "group": "sprouts", "ip": "203.0.113.9", "power": "running"}}], "servers": []})
    set_service(DecisionService(store=store, providers=providers, model=KeyedModel(), saver=InMemorySaver()))
    from app.main import app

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
    env["OPS_AGENT_API_URL"] = f"http://127.0.0.1:{PORT}"
    code = subprocess.call(["node", "--no-warnings", "--import", "./tests/support/resolve-ts.mjs", "tests/ops-engine.mjs"], cwd=ui, env=env, timeout=600)
    server.should_exit = True
    thread.join(timeout=10)
    sys.exit(code)


if __name__ == "__main__":
    main()
