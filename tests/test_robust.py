"""Robustness: general operations, choice memory, the follow-up read loop, model fast path, and cache fallback."""

from __future__ import annotations

import time

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.decide import memory
from app.decide.gates import authorize, extend, register
from app.decide.intents import decide_intent
from app.decide.providers import _Cache, mock_providers, set_providers
from app.decide.rules import Candidate, resolve
from app.decide.service import DecisionService, set_service
from app.decide.slots import Slots, needs_model
from app.decide.store import MemoryDocStore, set_default_store

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}
MEMBER = {"user_id": "member-1", "role": "member", "email": "member@example.com"}


@pytest.fixture()
def env():
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    set_providers(providers)
    service = DecisionService(store=store, providers=providers, model=None, saver=InMemorySaver())
    set_service(service)
    yield {"store": store, "service": service, "providers": providers}
    set_default_store(None)
    set_providers(None)
    set_service(None)


# Any operation: a change with no dedicated workflow is planned, not refused ---------------------------


@pytest.mark.parametrize(
    "question",
    [
        "clear the redis cache on sprouts-prod-app",
        "delete old log files on sprouts-test-db",
        "create a cron entry for the backup script on sprouts-prod-app",
        "prune unused docker images on sprouts-test-app",
    ],
)
def test_general_operation_is_a_clear_write(question):
    decided = decide_intent(question, names_target=True)
    assert decided.intent == "operate" and decided.confidence == 100


def test_operation_question_is_not_a_write():
    assert decide_intent("why did the delete of old images fail", names_target=True).intent != "operate"


def test_dedicated_workflow_beats_general_operation():
    assert decide_intent("restart and remove the nginx container on sprouts-prod-app", names_target=True).intent == "containers"


def test_operation_is_delegated_with_writes_and_tiered(env):
    d = env["service"].decide("op1", "clear the redis cache on sprouts-prod-app", MEMBER)
    assert d["kind"] == "delegate" and d["intent"] == "operate"
    assert d["constraints"]["writes"] is True and "vm.ssh" in d["constraints"]["allowed_tools"]
    checked = env["service"].submit_steps(d["id"], [{"tool": "vm.ssh", "args": {"machine": d["constraints"].get("machine", ""), "command": "redis-cli FLUSHALL"}}])
    assert checked["ok"] is True
    saved = env["service"].get(d["id"])
    assert saved["needs_approval"] is True  # a member's write waits for an admin


def test_operation_refuses_chained_commands(env):
    d = env["service"].decide("op2", "delete old log files on sprouts-test-db", ADMIN)
    assert d["kind"] == "delegate", d
    bad = env["service"].submit_steps(d["id"], [{"tool": "vm.ssh", "args": {"machine": d["constraints"].get("machine", ""), "command": "rm -rf /var/log/*; reboot"}}])
    assert bad["ok"] is False


# Choice memory --------------------------------------------------------------------------------------


def test_memory_breaks_a_near_tie_but_not_a_weak_match():
    store = MemoryDocStore()
    near = resolve("jenkins_job", [Candidate("job-a", 70), Candidate("job-b", 60)])
    assert near.outcome == "ask"
    for _ in range(3):
        memory.record(store, "jenkins_job", "deploy sprouts api prod", "job-a")
    again = memory.apply(store, near, "deploy sprouts api prod")
    assert again.outcome == "pick" and again.chosen.name == "job-a" and again.rule == "learned_preference"
    weak = resolve("jenkins_job", [Candidate("job-a", 20), Candidate("job-b", 10)])
    assert memory.apply(store, weak, "deploy sprouts api prod").outcome == "ask"


def test_memory_ignores_unrelated_words():
    store = MemoryDocStore()
    memory.record(store, "jenkins_job", "deploy sprouts api prod", "job-a")
    near = resolve("jenkins_job", [Candidate("job-a", 70), Candidate("job-b", 60)])
    assert memory.apply(store, near, "grafana dashboards").outcome == "ask"


def test_choose_records_memory(env):
    svc = env["service"]
    d = svc.decide("m1", "deploy sprouts backend prod", ADMIN)
    option = d["choice"]["options"][0]
    svc.choose("m1", d["choice"]["choice_id"], option["id"], ADMIN)
    assert env["store"].get(memory.COLLECTION, f"{d['choice']['kind']}:{option['name']}")["picks"] == 1


# Follow-up read loop --------------------------------------------------------------------------------


def _running(env, question="show error logs for sprouts backend"):
    d = env["service"].decide("f1", question, ADMIN)
    assert d["kind"] == "plan", d
    gate = register("RF-1", d, ADMIN)
    assert gate["state"] == "approved"
    return env["service"].get(d["id"])


def test_followup_adds_reads_and_renews_hash(env):
    d = _running(env)
    old = d["plan_hash"]
    out = extend("RF-1", d, [{"tool": "prom.query", "args": {"service": "sproutsbackend", "query": "up"}}])
    assert out["ok"] is True and out["plan_hash"] != old
    new_step = out["added"][0]
    assert authorize("RF-1", new_step["id"], new_step, out["plan_hash"])["ok"] is True
    assert authorize("RF-1", new_step["id"], new_step, old)["ok"] is False


def test_followup_refuses_writes(env):
    d = _running(env)
    out = extend("RF-1", d, [{"tool": "jenkins.build", "job": "production/SproutsBackend-Prod-Deploy"}])
    assert out["ok"] is False
    out = extend("RF-1", d, [{"tool": "vm.ssh", "args": {"command": "docker rm -f sproutsbackend"}}])
    assert out["ok"] is False


def test_followup_rounds_are_capped(env):
    d = _running(env)
    for _ in range(3):
        out = extend("RF-1", d, [{"tool": "obs.service_health", "args": {"service": "sproutsbackend"}}])
        assert out["ok"] is True
        d = env["service"].get(d["id"])
    with pytest.raises(Exception):
        extend("RF-1", d, [{"tool": "obs.service_health", "args": {"service": "sproutsbackend"}}])


# Latency: the model call is skipped when the words settle everything ---------------------------------


def test_needs_model_fast_path():
    clear = Slots(question="deploy sprouts backend to staging", intent="deploy", intents=["deploy"], service="sproutsbackend")
    assert needs_model(clear) is False
    assert needs_model(Slots(question="deploy it again", intent="deploy", intents=["deploy"], service="sproutsbackend")) is True
    assert needs_model(Slots(question="what happened", intent="other", intents=["other"])) is True
    assert needs_model(Slots(question="deploy to staging", intent="deploy", intents=["deploy"])) is True


def test_slow_model_is_abandoned():
    from app.decide.slots import extract_with_model
    from app.registry.schema import load_registry

    class Slow:
        def with_structured_output(self, _):
            return self

        def invoke(self, _):
            time.sleep(2)
            raise AssertionError("should have been abandoned")

    slots = Slots(question="deploy sprouts backend", intent="deploy", intents=["deploy"])
    started = time.time()
    out = extract_with_model(Slow(), slots, load_registry(), [], {}, timeout=0.2)
    assert time.time() - started < 1.5 and out.intent == "deploy"


# Cache: a short outage serves the last good list --------------------------------------------------------


def test_cache_falls_back_to_last_good_list(monkeypatch):
    import app.decide.providers as providers

    cache = _Cache()
    assert cache.get("jobs", lambda: ["a", "b"]).items == ["a", "b"]
    monkeypatch.setattr(providers, "CACHE_SECONDS", 0.0)
    cache._data.clear()
    cache._good["jobs"] = (time.time() - 1, cache._good["jobs"][1])

    def down():
        raise RuntimeError("jenkins down")

    # Stale-but-recent: served at once while a background refresh runs.
    first = cache.get("jobs", down)
    assert first.items == ["a", "b"]
    time.sleep(0.2)
    second = cache._load("jobs", down)
    assert second.items == ["a", "b"] and second.stale and "jenkins down" in second.error


# Shell tiers match what the planner is told it may write ------------------------------------------------


@pytest.mark.parametrize(
    "command,tier",
    [
        ("free -m && cat /proc/loadavg", "T0"),
        ("docker ps -q | xargs docker inspect --format '{{.Name}} {{json .State}}'", "T0"),
        ("docker ps -q | xargs docker rm", "T3"),
        ("df -h && rm -rf /tmp/x", "T2"),
        ("find /var/log -name '*.gz' -mtime +7 -delete", "T2"),
        ("for i in a; do echo; done", "T3"),
        ("echo a & reboot", "T3"),
        ("ls | sh", "T3"),
    ],
)
def test_ssh_tier_rules(command, tier):
    from app.decide.planner import ssh_tier

    assert ssh_tier(command)[0] == tier


# Cost review: savings questions join Azure, cost and 90 days of VM usage in one read -----------------


@pytest.mark.parametrize(
    "question,days",
    [
        ("analyze full azure resource and our vm usage cpu metrics and memore metrics of last 90 days from grafana based on this provide a cost estimation report to reduce the cost of the azure", "90"),
        ("how can we reduce our azure bill", "90"),
        ("find underutilized vms over the last 30 days", "30"),
        ("cost saving recommendations for the last 3 months", "90"),
        ("check my last 90 days usage of my vm and then provide a cost estimation report", "90"),
        ("check usage of all my storage accounts, vms, key vaults and every other resource for the last 90 days", "90"),
        ("give me a 90-day azure usage and cost report", "90"),
        ("what did azure cost us over the past quarter", "90"),
        ("how much did we spend on azure in the last six months", "180"),
        ("forecast our azure bill", "90"),
        ("vm usage and cost for the last 6 weeks", "42"),
    ],
)
def test_cost_review_is_one_read(question, days):
    service = DecisionService(store=MemoryDocStore(), providers=mock_providers(), model=None, saver=InMemorySaver())
    d = service.decide("cr-1", question, {"user_id": "admin-1", "role": "admin", "email": "a@example.com"})
    assert d["intent"] == "cost_review" and d["confidence"] == 100
    assert d["kind"] == "plan", d
    assert [s["tool"] for s in d["steps"]] == ["azure.cost_review"]
    assert d["steps"][0]["tier"] == "T0" and d["steps"][0]["args"]["days"] == days
    assert d["needs_approval"] is False


def test_aws_cost_is_never_answered_with_azure_figures():
    for question in ("reduce our aws bill", "aws cost for the last 90 days", "ec2 usage and cost last month"):
        assert decide_intent(question).intent not in {"cost", "cost_review"}


def test_plain_cost_and_metrics_questions_keep_their_intents():
    assert decide_intent("cpu usage of sprouts-prod for the last 2 days").intent == "metrics"
    assert decide_intent("memory usage of the test vm today").intent == "metrics"
    assert decide_intent("what is the azure cost this month").intent == "cost"
    assert decide_intent("show cpu and memory for sprouts backend").intent == "metrics"
