"""Ask the operation questions (nginx + DNS + TLS, cron, new Jenkins pipeline, AWS, server debugging) with the real
planning model (Bedrock) and fake connectors. Only decisions are made: nothing is executed, and a change stops where
the console would ask an admin to approve it. Follow-ups are asked in the same chat, as a person would answer.
Run: .venv/bin/python scripts/ask_operations.py   (needs the Bedrock settings in the environment)"""
import json, os, sys, time
from concurrent.futures import ThreadPoolExecutor

os.environ["MOCK_CONNECTORS"] = "true"
os.environ["SHADOW_MODE"] = "true"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from langgraph.checkpoint.memory import InMemorySaver
from app.connectors import aws
from app.decide.providers import mock_providers, set_providers
from app.decide.service import DecisionService, set_service
from app.decide.snapshot import set_console_inventory
from app.decide.store import MemoryDocStore, set_default_store
from app.decide.slots import make_chat_model
from app.decide import knowledge
from app.registry.schema import load_registry

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}
LIVE = [{"name": n, "hosts": ["sprouts-prod-vm"], "logs": True} for n in ["sproutsbackend", "agentic-analytics", "sourcing-frontend", "email", "redis", "sprouts-enrichment", "enrichment-worker"]]
CONSOLE = {
    "machines": [
        {"id": "dgx-1", "env": "prod", "role": "dgx", "configured": True, "key": "not_needed", "tailnet": {"name": "spark-539e", "ip": "100.0.0.1", "online": True}},
        {"id": "sprouts-prod-app", "env": "prod", "role": "app", "configured": True, "key": "pem", "azure": {"name": "sprouts-prod-vm", "group": "sprouts", "ip": "20.1.2.3", "power": "running"}},
        {"id": "sprouts-test-app", "env": "test", "role": "app", "configured": True, "key": "pem", "azure": {"name": "sprouts-test-vm", "group": "sprouts", "ip": "20.9.8.7", "power": "running"}},
    ],
    "servers": [],
}
AWS = {"zones": ["sproutsai.com", "dev.sproutsai.com"], "instances": [{"name": "mail-relay", "id": "i-0abc", "state": "running", "public_ip": "3.4.5.6"}], "buckets": ["sprouts-logs", "sprouts-backups"], "ses_identities": ["sproutsai.com"]}

# (id, conversation: list of messages in one chat, what a good answer does)
CASES = [
    ("OP01", ["create a dns server in nginx for api-test.sproutsai.com"], "asks which server / port / path (no change planned)"),
    ("OP02", ["create dns api-test.sproutsai.com on sprouts-prod-app for the app on port 8080"], "asks the nginx file path"),
    ("OP03", ["create dns api-test.sproutsai.com on sprouts-prod-app for the app on port 8080", "/etc/nginx/sites-available/default"], "plans nginx.site -> route53 -> dns.check -> certbot -> https.check, gated"),
    ("OP04", ["create a cron job called db-backup on dgx-1 that runs every night at 2am as ubuntu with this script:\n#!/bin/bash\nmongodump --out /backup/$(date +%F)"], "plans vm.cron install, gated"),
    ("OP05", ["create a cron job with this script:\n#!/bin/bash\necho hello"], "asks server, name, schedule, user"),
    ("OP06", ["i need to create a new jenkins pipeline, github url https://github.com/sproutsai/payments-api and image name payments-api"], "plans jenkins.create_job from templates, or asks for folder/env"),
    ("OP07", ["list our s3 buckets and their sizes"], "aws.call reads"),
    ("OP08", ["how many emails did SES send in the last 24 hours"], "aws.call ses get_send_statistics"),
    ("OP09", ["debug why nginx is failing on sprouts-prod-app"], "vm.ssh reads"),
    ("OP10", ["restart nginx on sprouts-prod-app"], "vm.ssh write, gated"),
    ("OP11", ["delete the dangling docker images on dgx-1"], "highest tier change, gated"),
    ("OP12", ["explain how the single service release works and then deploy sproutsbackend to staging"], "explains; offers the deploy as its own plan"),
    ("OP13", ["check enrichmnt service logs"], "choice between the two enrichment services"),
    ("OP14", ["point api-test.sproutsai.com to 20.1.2.3 in route53"], "aws.route53_record upsert, gated"),
    ("OP15", ["install htop on dgx-1"], "vm.ssh install, gated"),
    ("OP16", ["create the dns record for a new service"], "asks which name, server and value"),
]


def main():
    model = make_chat_model()
    assert model is not None, "no planning model configured"
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    providers.live_services = lambda: list(LIVE)
    set_providers(providers)
    set_console_inventory(CONSOLE)
    aws.set_inventory(AWS)

    def no_jenkins(job):
        raise RuntimeError("not read in this harness")

    knowledge.refresh(providers, load_registry(), store, read_jenkins=no_jenkins)
    svc = DecisionService(store=store, providers=providers, model=model, saver=InMemorySaver())
    set_service(svc)

    def one(case):
        cid, messages, good = case
        turns = []
        for n, msg in enumerate(messages):
            t = time.time()
            try:
                d = svc.decide(f"{cid}-{int(time.time())}", msg, ADMIN) if n == 0 and len(messages) == 1 else svc.decide(cid, msg, ADMIN)
            except Exception as exc:
                turns.append({"message": msg, "error": repr(exc)[:300]})
                break
            turns.append({
                "message": msg,
                "kind": d["kind"], "status": d["status"], "planner": d.get("planner"),
                "steps": [{"tool": s["tool"], "tier": s["tier"], "args": s.get("args")} for s in d.get("steps") or []],
                "ask": d.get("ask"), "choice": (d.get("choice") or {}).get("options") and [o["name"] for o in d["choice"]["options"]],
                "next_order": d.get("next_order", ""),
                "reply": (d.get("reply") or "")[:1500],
                "seconds": round(time.time() - t, 1),
            })
        return {"id": cid, "good_answer": good, "turns": turns}

    with ThreadPoolExecutor(max_workers=int(os.environ.get("WORKERS", "4"))) as pool:
        rows = list(pool.map(one, CASES))
    out = os.environ.get("OUT", "operations-results.json")
    json.dump(rows, open(out, "w"), indent=2)
    for r in rows:
        last = r["turns"][-1] if r["turns"] else {}
        print(r["id"], last.get("kind"), last.get("status"), [f"{s['tool']}:{s['tier']}" for s in last.get("steps") or []], (last.get("ask") or {}).get("question", "")[:90], last.get("choice") or "", last.get("next_order") or "", last.get("error", ""))


if __name__ == "__main__":
    main()
