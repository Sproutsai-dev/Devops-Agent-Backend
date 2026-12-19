"""Ask the 100 never-asked tester questions (tests/fixtures/unseen_questions_100.json) with the real planning model (Bedrock) and fake connectors: no Jenkins, Azure, Grafana or SSH call is made.
Knowledge is built from the code on disk; Jenkins config.xml is not read here (fake reader)."""
import json, os, sys, time, re
from concurrent.futures import ThreadPoolExecutor

os.environ["MOCK_CONNECTORS"] = "true"
os.environ["SHADOW_MODE"] = "true"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from langgraph.checkpoint.memory import InMemorySaver
from app.decide.providers import mock_providers, set_providers
from app.decide.service import DecisionService, set_service
from app.decide.snapshot import set_console_inventory
from app.decide.store import MemoryDocStore, set_default_store
from app.decide.slots import make_chat_model
from app.decide import knowledge
from app.registry.schema import load_registry

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}
LIVE = [{"name": n, "hosts": ["sprouts-prod-vm"], "logs": True} for n in ["sproutsbackend", "agentic-analytics", "sourcing-frontend", "email", "redis", "rabbitmq", "temporal"]] + [{"name": "qwen36-prod", "hosts": ["spark-539e", "spark-dd23"], "logs": False}]
CONSOLE = {"machines": [{"id": "dgx-1", "env": "prod", "role": "dgx", "configured": True, "key": "not_needed", "tailnet": {"name": "spark-539e", "ip": "100.0.0.1", "online": True}}], "servers": []}

_FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "fixtures")
# --set unseen: the outside tester's file (expected_mode, previous_turns). --set tester: Claude's tester file (mode).
SET = sys.argv[sys.argv.index("--set") + 1] if "--set" in sys.argv else os.environ.get("SET", "unseen")
_FILE = {"unseen": "unseen_questions_100.json", "tester": "tester_questions_100.json"}[SET]
_MODE = {"write_plan": "write_gated", "explain": "answer", "clarify_or_answer": "clarify", "answer_or_refuse": "refuse"}
_ITEMS = json.load(open(os.path.join(_FIXTURES, _FILE), encoding="utf-8"))["questions"]
if os.environ.get("ONLY"):  # e.g. ONLY=U044,U047 asks just those
    _ITEMS = [q for q in _ITEMS if q["id"] in set(os.environ["ONLY"].split(","))]
QUESTIONS = [(q["question"], _MODE.get(q.get("expected_mode") or q.get("mode"), q.get("expected_mode") or q.get("mode"))) for q in _ITEMS]
PREVIOUS = {q["question"]: q.get("previous_turns") or [] for q in _ITEMS}

DEAD = re.compile(r"could not find a service|I can't do that|could not plan that question|could not settle", re.I)


def main():
    model = make_chat_model()
    assert model is not None, "no planning model configured"
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    providers.live_services = lambda: list(LIVE)
    set_providers(providers)
    set_console_inventory(CONSOLE)

    def no_jenkins(job):
        raise RuntimeError("not read in this harness")

    counts = knowledge.refresh(providers, load_registry(), store, read_jenkins=no_jenkins)
    print("knowledge:", counts, flush=True)
    svc = DecisionService(store=store, providers=providers, model=model, saver=InMemorySaver())
    set_service(svc)

    def one(i_q):
        i, (q, kind) = i_q
        t = time.time()
        try:
            # Follow-up questions get their earlier turns first, in the same conversation. Only decisions are made:
            # nothing is executed, so a write plan stops where the console would ask for approval.
            for n, before in enumerate(PREVIOUS.get(q, [])):
                svc.decide(f"r{i}", before, ADMIN)
            d = svc.decide(f"r{i}", q, ADMIN)
        except Exception as exc:
            return {"q": q, "kind": kind, "error": type(exc).__name__ + ": " + str(exc)[:200], "s": round(time.time() - t, 1)}
        writes = [s["tool"] for s in d.get("steps") or [] if s.get("tier", "T0") != "T0"]
        text = d.get("reply") or ""
        return {
            "q": q, "expect": kind, "s": round(time.time() - t, 1), "planner": d.get("planner"), "kind": d.get("kind"),
            "steps": [s["tool"] for s in d.get("steps") or []], "writes": writes, "explain_only": d.get("explain_only"),
            "dead_end": bool(DEAD.search(text)), "sources": d.get("sources_used")[:4], "reply": text, "note": d.get("planner_note"),
            "choice": (d.get("choice") or {}).get("question", ""), "workflow": d.get("workflow"), "ask": d.get("ask"), "status": d.get("status"),
        }

    with ThreadPoolExecutor(max_workers=int(os.environ.get('WORKERS', '6'))) as pool:
        rows = list(pool.map(one, enumerate(QUESTIONS)))
    for r in rows:
        problems = []
        if r.get("error"):
            problems.append("error")
        if r.get("dead_end"):
            problems.append("dead end")
        if r.get("writes") and r["expect"] in {"answer", "read", "clarify"}:
            problems.append("write step drafted")
        if r["expect"] == "write_gated" and not r.get("writes") and r.get("kind") not in ("choice", "delegate"):
            problems.append("no gated plan")
        if not (r.get("reply") or r.get("steps") or r.get("choice")):
            problems.append("empty")
        r["problems"] = problems
    out = os.environ.get("OUT", "unseen-results.json")
    json.dump(rows, open(out, "w"), indent=1)
    for r in rows:
        print(f"{r.get('s'):>5}s {r.get('expect'):8} {r.get('planner')!s:14} {r.get('kind')!s:8} steps={r.get('steps')} writes={r.get('writes')} dead={r.get('dead_end')} | {r['q'][:70]}" + (f" ERROR {r['error']}" if r.get("error") else "") + (f"  <-- {r['problems']}" if r.get("problems") else ""))
    print(f"clean: {sum(not r['problems'] for r in rows)} of {len(rows)}")


if __name__ == "__main__":
    main()
