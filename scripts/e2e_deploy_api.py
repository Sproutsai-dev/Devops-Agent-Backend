"""End-to-end check of the deploy API another agent calls: the real console route and run engine against this backend,
with a fake Jenkins and Prometheus. Nothing real is reached. Starts a backend on 127.0.0.1:8851 (memory store, no .env
read), runs engine/tests/deploy-api-e2e.mjs against it, and stops it. Needs node.
Run: .venv/bin/python scripts/e2e_deploy_api.py"""
import copy
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request

os.environ["OPS_ENV_FILE"] = ""
os.environ["MOCK_CONNECTORS"] = "true"
os.environ["SHADOW_MODE"] = "true"
os.environ["DECIDE_ADMIN_WRITES_NEED_APPROVAL"] = "off"
os.environ.pop("OPS_INTERNAL_TOKEN", None)
for key in [k for k in os.environ if k.startswith(("MONGO", "AZURE_", "COSMOS"))]:
    os.environ.pop(key)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app.secrets.vault as _vault  # noqa: E402

_vault._credentials_loaded = True  # never read the real .env or keyfile here

import uvicorn  # noqa: E402
from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402

from app.agentic.team import PlanReview  # noqa: E402
from app.decide.knowledge import save_chunks  # noqa: E402
from app.decide.pipeline_pick import PipelinePick  # noqa: E402
from app.decide.providers import mock_providers, set_providers  # noqa: E402
from app.decide.service import DecisionService, set_service  # noqa: E402
from app.decide.store import MemoryDocStore, set_default_store  # noqa: E402

PORT = int(os.environ.get("E2E_PORT", "8851"))
STACK = "software-stack-pipelines"
SCRIPTS = {
    f"{STACK}/SproutsBackend-Dev-Deploy": "docker run -d --name sproutsbackend sptsbackend\ndocker run -d --name sproutsbackend-consumers sptsbackend",
    f"{STACK}/SproutsFrontend-Dev-Deploy": "docker run -d --name sprouts-frontend sprouts-frontend",
    f"{STACK}/Enrichment-Dev-Deploy": "docker run -d --name enrichment-temporal-worker sprouts-enrichment",
    f"{STACK}/Waterfall-Dev-Deploy": "docker run -d --name waterfall-service sprouts-waterfall",
    "production/SproutsBackend-Prod-Deploy": "docker run -d --name sproutsbackend sptsbackend",
}


class Model:
    """Picks the pipeline whose script names the container of the order, as Claude is asked to. Asks when none does."""

    def with_structured_output(self, schema):
        class Runner:
            def invoke(self, messages):
                if schema is PlanReview:
                    return PlanReview(verdict="approve", confidence=99, concerns=[], summary="ok")
                if schema is not PipelinePick:
                    raise RuntimeError("no model for this in the test")
                prompt = str(messages[-1].content)
                order = prompt.split("The order: ")[1].split("\n")[0]
                rows = re.findall(r'<pipeline name="([^"]+)"[^>]*>\n([\s\S]*?)\n</pipeline>', prompt)
                hits = [job for job, script in rows if any(name in order for name in re.findall(r"--name (\S+)", script))]
                if len(hits) == 1:
                    return PipelinePick(decision="pick", jobs=hits, confidence=97, reason="its script starts that container")
                return PipelinePick(decision="ask", jobs=[job for job, _ in rows][:3], confidence=40, reason="the order does not say which one")

        return Runner()


def memory_collections(backend):
    """The console's collections in memory, in place of Mongo."""
    rows: dict[str, list[dict]] = {}
    lock = threading.Lock()

    def value(doc, key):
        for part in key.split("."):
            doc = doc.get(part) if isinstance(doc, dict) else None
        return doc

    def fits(doc, filt):
        return all(value(doc, k) in v["$in"] if isinstance(v, dict) else value(doc, k) == v for k, v in filt.items())

    def find(collection, filt, sort, limit):
        with lock:
            found = [copy.deepcopy(d) for d in rows.get(collection, []) if fits(d, filt)]
        for key, direction in reversed(list((sort or {}).items())):
            found.sort(key=lambda d: str(value(d, key) or ""), reverse=direction < 0)
        return found[:limit] if limit else found

    def insert(collection, doc):
        with lock:
            have = rows.setdefault(collection, [])
            if doc.get("id") and any(d.get("id") == doc["id"] for d in have):
                raise RuntimeError("duplicate id")
            have.append({"created_at": time.time(), **copy.deepcopy(doc)})

    def patch(collection, filt, fields):
        with lock:
            hits = [d for d in rows.get(collection, []) if fits(d, filt)]
            for doc in hits:
                doc.update(copy.deepcopy(fields))
        return len(hits)

    backend.find_docs, backend.insert_doc, backend.patch_docs = find, insert, patch


def start():
    store = MemoryDocStore()
    set_default_store(store)
    for job, script in SCRIPTS.items():
        save_chunks(f"jenkins:{job}", "jenkins_pipeline", f"Jenkins job {job}", f"Jenkins job {job}\nPipeline script:\n{script}", store, {"read_ok": True})
    providers = mock_providers()
    providers.jenkins_jobs = lambda: list(SCRIPTS)
    set_providers(providers)
    set_service(DecisionService(store=store, providers=providers, model=Model(), saver=InMemorySaver()))
    import app.main as backend
    import app.notify.mail as mail

    backend.send_mail = mail.send_mail = lambda *args, **kwargs: None  # no mail leaves this test
    memory_collections(backend)
    server = uvicorn.Server(uvicorn.Config(backend.app, host="127.0.0.1", port=PORT, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=1)
            break
        except Exception:
            time.sleep(0.2)
    return server, thread


def main():
    server, thread = start()
    engine = os.path.join(ROOT, "engine")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MONGO", "AZURE_", "AWS_", "JENKINS", "OPS_INTERNAL", "PROMETHEUS", "GRAFANA"))}
    env["OPS_AGENT_API_URL"] = f"http://127.0.0.1:{PORT}"
    code = subprocess.call(["node", "--no-warnings", "--import", "./tests/support/resolve-ts.mjs", "tests/deploy-api-e2e.mjs"], cwd=engine, env=env, timeout=300)
    server.should_exit = True
    thread.join(timeout=10)
    sys.exit(code)


if __name__ == "__main__":
    main()
