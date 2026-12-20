"""100 end-to-end scenarios for the decision service, gates, follow-up loop, fix loop and API.

The scenarios live in tests/scenarios_100.json. They are skipped in a normal test run; run them on purpose:

    RUN_SCENARIOS=1 .venv/bin/python -m pytest -q tests/test_scenarios_100.py

Every scenario uses in-memory storage and fake connectors (no Jenkins, Azure, Grafana, SES or SSH is called).
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from langgraph.checkpoint.memory import InMemorySaver

pytestmark = pytest.mark.skipif(os.environ.get("RUN_SCENARIOS") != "1", reason="set RUN_SCENARIOS=1 to run the 100 scenarios")

SCENARIOS = json.loads((Path(__file__).parent / "scenarios_100.json").read_text())["scenarios"]
ROLES = {
    "admin": {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"},
    "member": {"user_id": "member-1", "role": "member", "email": "member@example.com"},
}


# Environment ---------------------------------------------------------------------------------------------


@pytest.fixture()
def env():
    from app.decide.gates import set_system_state
    from app.decide.providers import mock_providers, set_providers
    from app.decide.remediation import set_remediations
    from app.decide.service import DecisionService, set_service
    from app.decide.store import MemoryDocStore, set_default_store
    from app.notify.outbox import Outbox, set_outbox

    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    set_providers(providers)
    service = DecisionService(store=store, providers=providers, model=None, saver=InMemorySaver())
    set_service(service)
    sent: list[tuple] = []
    outbox = Outbox(store=store, sender=lambda to, subject, text, html: sent.append((to, subject, text, html)))
    set_outbox(outbox)
    yield {"store": store, "service": service, "providers": providers, "sent": sent, "outbox": outbox}
    set_system_state({"kill_switch": False}, "scenario-cleanup", store)
    set_default_store(None)
    set_providers(None)
    set_service(None)
    set_outbox(None)
    set_remediations(None)


# Shared checks ---------------------------------------------------------------------------------------------


def _tools(decision: dict[str, Any]) -> list[str]:
    return [s.get("tool") for s in decision.get("steps") or []]


def check_decision(d: dict[str, Any], expect: dict[str, Any]) -> None:
    """Every key of `expect` is one check on a decision document."""
    steps = d.get("steps") or []
    constraints = d.get("constraints") or {}
    choice = d.get("choice") or {}
    for key, want in expect.items():
        if key == "kind":
            assert d["kind"] == want, f"kind {d['kind']} != {want}: {d.get('reply') or d.get('choice')}"
        elif key == "kind_in":
            assert d["kind"] in want, d["kind"]
        elif key == "intent":
            assert d["intent"] == want, d["intent"]
        elif key == "confidence":
            assert d["confidence"] == want, d["confidence"]
        elif key == "confidence_below":
            assert d["confidence"] < want, d["confidence"]
        elif key == "choice_kind":
            assert choice.get("kind") == want, choice
        elif key == "option_names_include":
            names = [o["name"] for o in choice.get("options") or []]
            for name in want:
                assert name in names, names
        elif key == "needs_approval":
            assert d["needs_approval"] is want
        elif key == "tools":
            assert _tools(d) == want, _tools(d)
        elif key == "tools_include":
            for tool in want:
                assert tool in _tools(d), _tools(d)
        elif key == "no_tool":
            assert want not in _tools(d), _tools(d)
        elif key == "all_reads":
            assert all(s.get("tier", "T0") == "T0" for s in steps) is want
        elif key == "job":
            assert steps[0].get("job") == want, steps[0]
        elif key == "step0_tool":
            assert steps[0]["tool"] == want, steps[0]
        elif key == "step0_args":
            for arg, value in want.items():
                assert steps[0]["args"].get(arg) == value, steps[0]["args"]
        elif key == "step0_has_args":
            for arg in want:
                assert steps[0]["args"].get(arg), steps[0]["args"]
        elif key == "writes":
            assert constraints.get("writes") is want, constraints
        elif key == "machine":
            assert constraints.get("machine") == want, constraints
        elif key == "allowed_tools_include":
            for tool in want:
                assert tool in (constraints.get("allowed_tools") or []), constraints
        elif key == "allowed_tools_empty":
            assert (constraints.get("allowed_tools") or []) == [], constraints
        elif key == "reply_contains":
            assert want in (d.get("reply") or ""), d.get("reply")
        elif key == "rule":
            rules = {r["kind"]: r["rule"] for r in d.get("resolutions") or []}
            for kind, rule in want.items():
                assert rules.get(kind) == rule, rules
        else:
            raise AssertionError(f"unknown decision check {key}")


def _raises(fn) -> bool:
    try:
        fn()
    except Exception:
        return True
    return False


# Scenario types ---------------------------------------------------------------------------------------------


def run_intent(sc: dict[str, Any], env: dict[str, Any]) -> None:
    from app.decide.intents import decide_intent

    got = decide_intent(sc["question"], names_target=sc.get("names_target", True))
    e = sc["expect"]
    if "intent" in e:
        assert got.intent == e["intent"], (got.intent, got.candidates)
    if "intent_not" in e:
        assert got.intent != e["intent_not"], (got.intent, got.candidates)
    if "confidence" in e:
        assert got.confidence == e["confidence"], (got.confidence, got.candidates)
    if "confidence_below" in e:
        assert got.confidence < e["confidence_below"], (got.confidence, got.candidates)
    for intent in e.get("intents_include", []):
        assert intent in got.intents, got.intents


def run_decide(sc: dict[str, Any], env: dict[str, Any]) -> None:
    if sc.get("datasource_down"):
        env["providers"].datasource_ok = lambda uid: False
    d = env["service"].decide(f"chat-{sc['id']}", sc["question"], ROLES[sc["role"]])
    check_decision(d, sc["expect"])


def run_flow(sc: dict[str, Any], env: dict[str, Any]) -> None:
    from app.decide import memory
    from app.decide.gates import (
        approval_mail,
        authorize,
        close_gate,
        consume_token,
        decide_gate,
        extend,
        issue_token,
        peek_token,
        register,
        set_system_state,
    )

    service = env["service"]
    vars: dict[str, Any] = {}
    last_extend: dict[str, Any] = {}
    prev_hash: dict[str, str] = {}

    def fresh(name: str) -> dict[str, Any]:
        return service.get(vars[name]["id"]) or vars[name]

    for op in sc["steps"]:
        kind = op["op"]
        e = op.get("expect") or {}
        if kind == "decide":
            chat = op.get("chat", f"chat-{sc['id']}")
            d = service.decide(chat, op["question"], ROLES[op["role"]], op.get("turn", ""))
            if "as" in op:
                vars[op["as"]] = d
            if e:
                check_decision(d, e)
        elif kind == "same_id":
            assert vars[op["a"]]["id"] == vars[op["b"]]["id"]
        elif kind == "choose":
            d = vars[op["from"]]
            option_id = op.get("option_id") or d["choice"]["options"][op["option"]]["id"]
            call = lambda: service.choose(op["chat"], d["choice"]["choice_id"], option_id, ROLES[op["role"]])
            if e.get("raises"):
                assert _raises(call), "expected the choice to be refused"
                continue
            out = call()
            if "as" in op:
                vars[op["as"]] = out
            if e:
                check_decision(out, e)
        elif kind == "cancel":
            d = vars[op["from"]]
            service.cancel_choice(op["chat"], d["choice"]["choice_id"], ROLES[op["role"]])
        elif kind == "memory_saved":
            d = vars[op["from"]]
            option = d["choice"]["options"][op["option"]]
            saved = env["store"].get(memory.COLLECTION, f"{d['choice']['kind']}:{option['name']}")
            assert saved and saved["picks"] == op["picks"], saved
        elif kind == "submit":
            d = vars[op["from"]]
            machine = (d.get("constraints") or {}).get("machine", "")
            steps = json.loads(json.dumps(op["steps"]).replace("$machine", machine))
            out = service.submit_steps(d["id"], steps)
            if "ok" in e:
                assert out["ok"] is e["ok"], out
        elif kind == "get":
            check_decision(fresh(op["from"]), e)
        elif kind == "register":
            d = fresh(op["from"])
            call = lambda: register(op["run"], d, ROLES[op["role"]])
            if e.get("raises"):
                assert _raises(call), "expected the run to be refused"
                continue
            gate = call()
            prev_hash[op["run"]] = d.get("plan_hash", "")
            if "state" in e:
                assert gate["state"] == e["state"], gate["state"]
        elif kind == "authorize":
            d = fresh(op["from"])
            step = dict(d["steps"][op["step"]])
            step.update(op.get("mutate") or {})
            out = authorize(op["run"], step["id"], step, op.get("hash") or d["plan_hash"])
            assert out["ok"] is e["ok"], out
            if "reason_contains" in e:
                assert e["reason_contains"] in out["reason"].lower(), out
        elif kind == "authorize_raw":
            out = authorize(op["run"], op["step_id"], op["step"], op["hash"])
            assert out["ok"] is e["ok"], out
        elif kind == "authorize_added":
            added = last_extend[op["run"]]["added"][0]
            digest = prev_hash[op["run"] + ":before"] if op.get("old_hash") else last_extend[op["run"]]["plan_hash"]
            out = authorize(op["run"], added["id"], added, digest)
            assert out["ok"] is e["ok"], out
        elif kind == "gate":
            call = lambda: decide_gate(op["run"], op["action"], ROLES[op["role"]])
            if e.get("raises"):
                assert _raises(call), "expected the gate action to be refused"
            else:
                call()
        elif kind == "close":
            close_gate(op["run"], op["state"])
        elif kind == "kill_switch":
            set_system_state({"kill_switch": op["on"]}, "admin-1")
        elif kind == "extend":
            d = fresh(op["from"])
            before = d.get("plan_hash", "")
            call = lambda: extend(op["run"], d, op["steps"])
            if e.get("raises"):
                assert _raises(call), "expected the follow-up to be refused"
                continue
            out = call()
            assert out["ok"] is e["ok"], out
            if out["ok"]:
                prev_hash[op["run"] + ":before"] = before
                last_extend[op["run"]] = out
            if e.get("hash_changed"):
                assert out["plan_hash"] != before
        elif kind == "token":
            vars[op["as"]] = issue_token(op["run"], op["action"], ROLES["admin"])
        elif kind == "token_not_stored":
            assert env["store"].get("approval_tokens_v2", vars[op["token"]]) is None
        elif kind == "peek":
            assert peek_token(vars[op["token"]])["ok"] is e["ok"]
        elif kind == "peek_raw":
            assert peek_token(op["token"])["ok"] is e["ok"]
        elif kind == "consume":
            call = lambda: consume_token(vars[op["token"]])
            if e.get("raises"):
                assert _raises(call), "expected the used token to be refused"
            else:
                assert call()["state"] == e["state"]
        elif kind == "approval_mail":
            queued = approval_mail(op["run"], [{"user_id": "admin-1", "email": "admin@example.com"}], "https://console.example", {"title": "Deploy"})
            assert len(queued) == e["queued"]
            assert env["outbox"].deliver_pending() == e["delivered"]
            _, _, text, html = env["sent"][0]
            assert e["text_contains"] in text and e["html_contains"] in html
        else:
            raise AssertionError(f"unknown flow op {kind}")


def run_ssh_tier(sc: dict[str, Any], env: dict[str, Any]) -> None:
    from app.decide.planner import ssh_tier

    assert ssh_tier(sc["command"])[0] == sc["expect"]["tier"], ssh_tier(sc["command"])


def run_memory(sc: dict[str, Any], env: dict[str, Any]) -> None:
    from app.decide import memory
    from app.decide.rules import Candidate, resolve
    from app.decide.store import MemoryDocStore

    store = MemoryDocStore()
    for kind, question, name in sc["records"]:
        memory.record(store, kind, question, name)
    res = resolve("jenkins_job", [Candidate(name, score) for name, score in sc["candidates"]])
    out = memory.apply(store, res, sc["question"])
    e = sc["expect"]
    assert out.outcome == e["outcome"], (out.outcome, out.rule)
    if "chosen" in e:
        assert out.chosen and out.chosen.name == e["chosen"]
    if "rule" in e:
        assert out.rule == e["rule"], out.rule


class _FakeModel:
    def __init__(self, diagnoses):
        self.diagnoses = list(diagnoses)

    def with_structured_output(self, schema):
        model = self

        class Runner:
            def invoke(self, messages):
                return schema(**model.diagnoses.pop(0))

        return Runner()


class _Executor:
    def __init__(self, mode: str = "ok"):
        self.calls: list[dict[str, Any]] = []
        self.mode = mode

    def __call__(self, step, context):
        self.calls.append(step)
        if self.mode == "same_error":
            return {"ok": step.get("tool") != "vm.status", "summary": "", "error": {"class": "unhealthy", "message": "exited 1"}}
        return {"ok": True, "summary": f"ran {step['tool']}"}


def run_fix(sc: dict[str, Any], env: dict[str, Any]) -> None:
    from app.decide.remediation import Remediations

    import os

    saved = {k: os.environ.get(k) for k in sc.get("env", {})}
    os.environ.update(sc.get("env", {}))
    try:
        _run_fix(sc, env)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _run_fix(sc: dict[str, Any], env: dict[str, Any]) -> None:
    from app.decide.remediation import Remediations

    executor = _Executor(sc.get("executor", "ok"))
    fixes = Remediations(store=env["store"], executor=executor, model=_FakeModel(sc["diagnoses"]), saver=InMemorySaver(), background=False)
    doc = fixes.start(f"chat-{sc['id']}", {"id": f"D-{sc['id']}", "constraints": {"failure": sc["failure"]}}, ROLES[sc["role"]])
    e = sc["expect"]
    if "status_before" in e:
        assert doc["status"] == e["status_before"], doc["status"]
    if "not_called_before" in e:
        assert not any(c["tool"] == e["not_called_before"] for c in executor.calls)
    if sc.get("review_as"):
        doc = fixes.review(doc["id"], "confirm", ROLES[sc["review_as"]])
        if "status_after_review" in e:
            assert doc["status"] == e["status_after_review"], doc["status"]
    if sc.get("approve_as"):
        doc = fixes.answer(doc["id"], True, ROLES[sc["approve_as"]])
    if sc.get("reject_as"):
        doc = fixes.answer(doc["id"], False, ROLES[sc["reject_as"]])
    if "status" in e:
        assert doc["status"] == e["status"], doc
    if "status_not" in e:
        assert doc["status"] != e["status_not"], doc
    if "stop_reason_contains" in e:
        assert e["stop_reason_contains"] in (doc.get("stop_reason") or ""), doc.get("stop_reason")
    if "executor_called" in e:
        assert any(c["tool"] == e["executor_called"] for c in executor.calls)
    if "never_called" in e:
        assert not any(c["tool"] == e["never_called"] for c in executor.calls)


def _client(monkeypatch, env_vars: dict[str, Any]):
    from fastapi.testclient import TestClient

    for name, value in env_vars.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    from app.main import app

    return TestClient(app)


def run_api(sc: dict[str, Any], env: dict[str, Any], monkeypatch) -> None:
    client = _client(monkeypatch, sc.get("env") or {})
    res = client.request(sc["method"], sc["path"], headers=sc.get("headers") or {}, json=sc.get("body"))
    assert res.status_code == sc["expect_status"], (res.status_code, res.text[:300])


def run_api_flow(sc: dict[str, Any], env: dict[str, Any], monkeypatch) -> None:
    client = _client(monkeypatch, sc.get("env") or {})
    headers = {"x-ops-user": "admin-1", "x-ops-role": "admin"}
    first = client.post("/api/v1/internal/decide", json={"chat_id": "api-1", "question": "deploy sprouts backend prod"}, headers=headers)
    assert first.status_code == 200, first.text
    body = first.json()
    e = sc["expect"]
    assert body["kind"] == e["first_kind"]
    second = client.post(f"/api/v1/internal/chats/api-1/choices/{body['choice']['choice_id']}", json={"option_id": "o1"}, headers=headers)
    assert second.status_code == 200 and second.json()["kind"] == e["second_kind"], second.text
    ctx = client.get("/api/v1/internal/chats/api-1/context", headers=headers).json()
    assert ctx["bindings"]["job"]["value"] == e["bound_job"]


def run_api_flow_context(sc: dict[str, Any], env: dict[str, Any], monkeypatch) -> None:
    client = _client(monkeypatch, sc.get("env") or {})
    headers = {"x-ops-user": "admin-1", "x-ops-role": "admin"}
    client.post("/api/v1/internal/decide", json={"chat_id": "api-2", "question": "deploy sprouts backend to staging"}, headers=headers)
    ctx = client.get("/api/v1/internal/chats/api-2/context", headers=headers).json()
    stale = client.put("/api/v1/internal/chats/api-2/context", json={"context": ctx}, headers={**headers, "if-match": "0"})
    assert stale.status_code == sc["expect_status"], stale.text


def run_needs_model(sc: dict[str, Any], env: dict[str, Any]) -> None:
    from app.decide.slots import Slots, needs_model

    assert needs_model(Slots(**sc["slots"])) is sc["expect"]["needs_model"]


def run_slow_model(sc: dict[str, Any], env: dict[str, Any]) -> None:
    from app.decide.slots import Slots, extract_with_model
    from app.registry.schema import load_registry

    class Slow:
        def with_structured_output(self, _):
            return self

        def invoke(self, _):
            time.sleep(2)
            raise AssertionError("the slow model should have been abandoned")

    slots = Slots(question="deploy sprouts backend", intent="deploy", intents=["deploy"])
    started = time.time()
    out = extract_with_model(Slow(), slots, load_registry(), [], {}, timeout=sc["timeout"])
    assert time.time() - started < sc["expect"]["max_seconds"]
    assert out.intent == sc["expect"]["intent"]


def run_cache_fallback(sc: dict[str, Any], env: dict[str, Any]) -> None:
    from app.decide.providers import _Cache

    cache = _Cache()
    assert cache.get("jobs", lambda: ["a", "b"]).items == ["a", "b"]

    def down():
        raise RuntimeError("jenkins down")

    out = cache._load("jobs", down)
    assert out.items == sc["expect"]["items"] and out.stale is sc["expect"]["stale"] and "jenkins down" in out.error


def run_outbox_retry(sc: dict[str, Any], env: dict[str, Any]) -> None:
    from app.decide.store import MemoryDocStore
    from app.notify.outbox import Outbox

    store = MemoryDocStore()

    def boom(*args):
        raise RuntimeError("smtp down")

    box = Outbox(store=store, sender=boom)
    mail = box.enqueue("a@example.com", "s", "t")
    now = datetime.now(timezone.utc)
    for attempt in range(5):
        box.deliver_pending(now + timedelta(hours=attempt + 1))
    row = store.get("mail_outbox", mail["id"])
    e = sc["expect"]
    assert row["state"] == e["state"] and row["attempts"] == e["attempts"] and e["error_contains"] in row["error"]


RUNNERS = {
    "intent": run_intent,
    "decide": run_decide,
    "flow": run_flow,
    "ssh_tier": run_ssh_tier,
    "memory": run_memory,
    "fix": run_fix,
    "needs_model": run_needs_model,
    "slow_model": run_slow_model,
    "cache_fallback": run_cache_fallback,
    "outbox_retry": run_outbox_retry,
}
API_RUNNERS = {"api": run_api, "api_flow": run_api_flow, "api_flow_context": run_api_flow_context}


def test_there_are_exactly_100_scenarios():
    assert len(SCENARIOS) == 100
    assert len({sc["id"] for sc in SCENARIOS}) == 100
    assert all(sc["type"] in RUNNERS or sc["type"] in API_RUNNERS for sc in SCENARIOS)


@pytest.mark.parametrize("sc", SCENARIOS, ids=[f"{sc['id']}-{sc['area']}" for sc in SCENARIOS])
def test_scenario(sc, env, monkeypatch):
    if sc["type"] in API_RUNNERS:
        API_RUNNERS[sc["type"]](sc, env, monkeypatch)
    else:
        for name, value in (sc.get("env") or {}).items():
            monkeypatch.setenv(name, str(value))
        RUNNERS[sc["type"]](sc, env)
