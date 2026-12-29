"""End-to-end check of the agentic layer: the real console runtime against this backend, whose agent loop reads from
a simulated console (error counts, health, image digests). Nothing reaches a server, Jenkins, Azure or AWS.
Starts a backend on 127.0.0.1:8849 (memory store, no .env read), runs engine/tests/agentic.mjs against it,
and stops it. Run: .venv/bin/python scripts/e2e_agentic.py"""
import os
import subprocess
import sys
import threading
import time
import urllib.request

os.environ["OPS_ENV_FILE"] = ""
os.environ["MOCK_CONNECTORS"] = "true"
os.environ["SHADOW_MODE"] = "true"
os.environ["AGENT_AUTO_INVESTIGATE"] = "on"
os.environ["AGENT_WATCH_INTERVAL_SECONDS"] = "0"
os.environ.pop("OPS_INTERNAL_TOKEN", None)
for key in [k for k in os.environ if k.startswith(("MONGO", "AZURE_", "COSMOS"))]:
    os.environ.pop(key)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import app.secrets.vault as _vault  # noqa: E402

_vault._credentials_loaded = True

import uvicorn  # noqa: E402
from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402

from app.agentic import grants  # noqa: E402
from app.decide.remediation import Remediations, set_remediations  # noqa: E402
from app.decide.store import MemoryDocStore, set_default_store  # noqa: E402
from scripted_model import TeamModel  # noqa: E402

PORT = 8849


class SimConsole:
    """Error lines spike after a deploy, health holds, and changes run only with a matching grant."""

    def __init__(self, store):
        self.store = store
        self.digest = "sha256:" + "a" * 64
        self.reads = 0

    def __call__(self, step, context):
        tool = step.get("tool")
        if step.get("tier", "T0") != "T0":
            ok, reason = grants.consume(self.store, context.get("grant", ""), step)
            if not ok:
                return {"ok": False, "summary": "", "error": {"class": "refused", "message": reason}}
            if tool == "jenkins.build" and step["args"].get("digest"):
                self.digest = step["args"]["digest"]
            if tool == "jenkins.set_tag":
                self.tag = step["args"].get("TAG")
            return {"ok": True, "summary": f"Shadow: would run {tool}"}
        if tool == "obs.error_rate":
            self.reads += 1
            return {"ok": True, "summary": f"error_lines={90 if self.digest.endswith('a') else 2} window=1m"}
        if tool == "obs.service_health":
            return {"ok": True, "summary": "Health endpoint: api matches api and is healthy."}
        if tool == "obs.running_digest":
            return {"ok": True, "summary": f"api: running_digest={self.digest}"}
        if tool == "jenkins.read_config":
            return {"ok": True, "summary": f"TAG = '{getattr(self, 'tag', '')}'"}
        if tool == "vm.status":
            return {"ok": False, "summary": "", "error": {"class": "unhealthy", "message": "api Exited (1)"}}
        return {"ok": True, "summary": f"read {tool}"}

    def reset(self):
        self.digest = "sha256:" + "a" * 64


def team():
    """The agents' answers for "fix api on sprouts-test-app": two changes, one after the other, then the goal."""
    change = lambda name: {"tool": "vm.containers", "args": {"machine": "sprouts-test-app", "action": "restart", "targets": name}, "confidence": 95, "why": f"{name} exited"}  # noqa: E731
    agree = {"verdict": "approve", "confidence": 96, "summary": "The right container."}
    assign = lambda name: {"next": "build", "build": f"restart {name}", "cause": f"{name} exited", "confidence": 95, "reason": f"{name} is down.", "plan": [{"agent": "build", "task": f"restart {name}", "status": "doing"}]}  # noqa: E731
    return TeamModel(
        orchestrator=[{"next": "research", "research": ["What stopped?"], "reason": "The cause is not known."}, assign("redis"), assign("api"), {"next": "goal_met", "cause": "both are up", "confidence": 95, "summary": "api answers again."}],
        research=[{"reads": [{"tool": "vm.ssh", "args": {"machine": "sprouts-test-app", "command": "docker ps -a"}}]}, {"findings": "redis and api exited.", "confidence": 95}],
        build=[{"change": change("redis")}, {"change": change("api")}],
        review=[agree, agree],
        goal=[{"met": True, "summary": "Both containers are up."}],
    )


def main():
    store = MemoryDocStore()
    set_default_store(store)
    console = SimConsole(store)

    crew = Remediations(store=store, executor=lambda step, ctx: {"ok": True, "summary": "redis Up 2 seconds\napi Up 2 seconds"} if step["tool"] == "vm.status" else console(step, ctx), model=team(), saver=InMemorySaver(), background=True)

    class Resetting(Remediations):
        def start(self, chat_id, decision, principal):
            return crew.start(chat_id, decision, principal)

        def answer(self, rid, approved, by):
            return (crew if rid.startswith("FX") else super()).answer(rid, approved, by)

        def start_watch(self, req, principal):
            console.reset()
            return super().start_watch(req, principal)

    set_remediations(Resetting(store=store, executor=console, model=None, saver=InMemorySaver(), background=True, sleep=lambda s: None))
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
    engine = os.path.join(ROOT, "engine")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MONGO", "AZURE_", "AWS_", "JENKINS", "OPS_INTERNAL"))}
    env["OPS_AGENT_API_URL"] = f"http://127.0.0.1:{PORT}"
    code = subprocess.call(["node", "--no-warnings", "--import", "./tests/support/resolve-ts.mjs", "tests/agentic.mjs"], cwd=engine, env=env, timeout=600)
    server.should_exit = True
    thread.join(timeout=10)
    sys.exit(code)


if __name__ == "__main__":
    main()
