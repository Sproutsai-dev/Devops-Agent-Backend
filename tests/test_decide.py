"""Decision service: confidence for every question, choices, chat memory, gates, approvals, mail, fix loop."""

from __future__ import annotations

import threading

import pytest
from fastapi.testclient import TestClient
from langgraph.checkpoint.memory import InMemorySaver

from app.decide.context import ChatContextStore
from app.decide.gates import authorize, consume_token, decide_gate, issue_token, peek_token, register, set_system_state
from app.decide.intents import decide_intent
from app.decide.planner import ssh_tier, validate_steps
from app.decide.providers import mock_providers, set_providers
from app.decide.remediation import Remediations, set_remediations
from app.decide.service import DecisionService, set_service
from app.decide.store import MemoryDocStore, set_default_store
from app.notify.outbox import Outbox, set_outbox

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}
MEMBER = {"user_id": "member-1", "role": "member", "email": "member@example.com"}


class FakeExecutor:
    def __init__(self, script=None):
        self.calls = []
        self.script = script or (lambda step, n: {"ok": True, "summary": f"ran {step['tool']}"})

    def __call__(self, step, context):
        self.calls.append(step)
        return self.script(step, len(self.calls))


@pytest.fixture()
def env():
    store = MemoryDocStore()
    set_default_store(store)
    providers = mock_providers()
    set_providers(providers)
    service = DecisionService(store=store, providers=providers, model=None, saver=InMemorySaver())
    set_service(service)
    sent = []
    outbox = Outbox(store=store, sender=lambda to, subject, text, html: sent.append((to, subject, text, html)))
    set_outbox(outbox)
    executor = FakeExecutor()
    fixes = Remediations(store=store, executor=executor, model=None, saver=InMemorySaver(), background=False)
    set_remediations(fixes)
    yield {"store": store, "service": service, "providers": providers, "sent": sent, "outbox": outbox, "executor": executor, "fixes": fixes}
    set_default_store(None)
    set_providers(None)
    set_service(None)
    set_outbox(None)
    set_remediations(None)


# Intent scoring: every question gets an intent and a confidence -----------------------------------


@pytest.mark.parametrize(
    "question,intent,confidence",
    [
        ("deploy sprouts backend prod", "deploy", 100),
        ("Find the error logs of sprouts backend from Grafana", "logs", 100),
        ("deploy it again with 0.01.28.06", "deploy", 100),
        ("start the deploy of sprouts backend to prod", "deploy", 100),
        ("what is the patch branch", "other", 100),
        ("show cpu and memory for sprouts backend", "metrics", 100),
        ("what is the azure cost this month", "cost", 100),
        ("do not deploy, just show the logs for gtm backend", "logs", 100),
    ],
)
def test_intent_golden(question, intent, confidence):
    decided = decide_intent(question, names_target=True)
    assert decided.intent == intent
    assert decided.confidence == confidence


def test_write_competing_with_read_asks():
    decided = decide_intent("check logs and restart sproutsbackend", names_target=True)
    assert decided.confidence < 100


# Decisions ---------------------------------------------------------------------------------------


def test_staging_deploy_is_planned_at_100(env):
    d = env["service"].decide("c1", "deploy sprouts backend to staging", ADMIN)
    assert d["kind"] == "plan" and d["confidence"] == 100
    assert [s["tool"] for s in d["steps"]] == ["jenkins.build", "obs.verify_release"]
    assert d["steps"][0]["job"] == "software-stack-pipelines/SproutsBackend-Dev-Deploy"
    assert d["needs_approval"] is True  # the same rule as the run gate: an admin's own writes wait for approval too


def test_admin_self_run_setting_matches_the_gate(env, monkeypatch):
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    d = env["service"].decide("c1", "deploy sprouts backend to staging", ADMIN)
    assert d["needs_approval"] is False
    gate = register("R-self", d, ADMIN, env["store"])
    assert gate["state"] == "approved"


def test_prod_deploy_asks_for_tag_then_plans(env):
    svc = env["service"]
    d = svc.decide("c1", "deploy sprouts backend prod", MEMBER)
    assert d["kind"] == "choice" and d["choice"]["kind"] == "tag" and d["confidence"] < 100
    names = [o["name"] for o in d["choice"]["options"]]
    assert "Keep the tag already set on the job" in names
    d = svc.choose("c1", d["choice"]["choice_id"], d["choice"]["options"][0]["id"], MEMBER)
    assert d["kind"] == "plan" and d["confidence"] == 100
    assert d["steps"][0]["tool"] == "jenkins.set_tag"
    assert all("CP-Prod" not in (s.get("job") or "") for s in d["steps"])
    assert d["needs_approval"] is True  # a member's writes wait for an admin


def test_named_tag_in_acr_is_exact(env):
    d = env["service"].decide("c1", "deploy sprouts backend prod 0.01.28.06", ADMIN)
    assert d["kind"] == "plan"
    assert d["steps"][0]["args"]["tag"] == "0.01.28.06"
    assert d["needs_approval"] is True  # an admin's writes wait for approval unless DECIDE_ADMIN_WRITES_NEED_APPROVAL=off


def test_follow_up_uses_chat_bindings(env):
    svc = env["service"]
    svc.decide("c1", "deploy sprouts backend prod 0.01.28.06", ADMIN)
    d = svc.decide("c1", "deploy it again", ADMIN)
    assert d["kind"] == "plan"
    assert d["steps"][-2]["job"] == "production/SproutsBackend-Prod-Deploy"
    rules = {r["kind"]: r["rule"] for r in d["resolutions"]}
    assert rules["jenkins_job"] == "bound"
    d = svc.decide("c1", "show me the error logs", ADMIN)
    assert d["kind"] == "plan" and d["steps"][0]["args"]["container"] == "sproutsbackend"


def test_choice_answered_once(env):
    svc = env["service"]
    d = svc.decide("c1", "deploy sprouts backend prod", ADMIN)
    choice_id = d["choice"]["choice_id"]
    svc.choose("c1", choice_id, "o1", ADMIN)
    with pytest.raises(Exception):
        svc.choose("c1", choice_id, "o1", ADMIN)


def test_member_cannot_answer_someone_elses_choice(env):
    svc = env["service"]
    d = svc.decide("c1", "deploy sprouts backend prod", ADMIN)
    with pytest.raises(Exception):
        svc.choose("c1", d["choice"]["choice_id"], "o1", MEMBER)


def test_logs_without_loki_labels_reply_instead_of_guessing(env):
    d = env["service"].decide("c1", "show logs for resume match", ADMIN)
    assert d["kind"] == "reply" and "Loki labels" in d["reply"]


def test_grafana_datasource_down_is_a_reply(env):
    env["providers"].datasource_ok = lambda uid: False
    d = env["service"].decide("c1", "show error logs for sprouts backend", ADMIN)
    assert d["kind"] == "reply" and "not answering" in d["reply"]


def test_intent_choice_for_mixed_question(env):
    d = env["service"].decide("c1", "check logs and restart sproutsbackend", ADMIN)
    assert d["kind"] == "choice" and d["choice"]["kind"] == "intent"
    assert any(o["name"] == "reply" for o in d["choice"]["options"])


def test_question_is_delegated_read_only(env):
    d = env["service"].decide("c1", "what is the patch branch", ADMIN)
    assert d["kind"] == "delegate" and d["constraints"]["writes"] is False
    bad = env["service"].submit_steps(d["id"], [{"tool": "jenkins.build", "job": "production/SproutsBackend-Prod-Deploy"}])
    assert bad["ok"] is False
    good = env["service"].submit_steps(d["id"], [{"tool": "release.branch"}])
    assert good["ok"] is True and good["plan_hash"]


def test_idempotent_by_client_turn(env):
    a = env["service"].decide("c1", "deploy sprouts backend to staging", ADMIN, client_turn_id="t1")
    b = env["service"].decide("c1", "deploy sprouts backend to staging", ADMIN, client_turn_id="t1")
    assert a["id"] == b["id"]


def test_fix_without_failure_replies(env):
    d = env["service"].decide("c1", "fix it", ADMIN)
    assert d["kind"] == "reply"


# Validation --------------------------------------------------------------------------------------


def test_ssh_tiers():
    assert ssh_tier("docker ps")[0] == "T0"
    assert ssh_tier("docker logs api --tail 50 | grep -i error")[0] == "T0"
    assert ssh_tier("systemctl restart nginx")[0] == "T1"
    assert ssh_tier("cat /etc/hosts; rm -rf /")[0] == "T3"
    assert ssh_tier("ls | sh")[0] == "T3"


def test_validate_rejects_other_machine():
    rejected = validate_steps("ssh", {"allowed_tools": ["vm.ssh"], "machine": "sprouts-prod-app"}, [{"tool": "vm.ssh", "args": {"machine": "sprouts-prod-db", "command": "df -h"}}])
    assert rejected and "not the resolved server" in rejected[0]["reason"]


# Context ------------------------------------------------------------------------------------------


def test_context_update_survives_races():
    store = MemoryDocStore()
    contexts = ChatContextStore(store)

    def worker(n):
        for i in range(10):
            contexts.update("c1", lambda ctx: ChatContextStore.add_turn(ctx, "user", f"{n}-{i}"), attempts=50)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert contexts.get("c1")["turn_count"] == 40
    assert len(contexts.get("c1")["turns"]) == 12


# Gates and approvals --------------------------------------------------------------------------------


def _planned(env, who, question="deploy sprouts backend prod 0.01.28.06"):
    d = env["service"].decide("c9", question, who)
    assert d["kind"] == "plan"
    return d


def test_admin_write_waits_for_approval_by_default(env):
    d = _planned(env, ADMIN)
    gate = register("R-0", d, ADMIN)
    assert gate["state"] == "awaiting_approval"
    step = d["steps"][0]
    assert authorize("R-0", step["id"], step, d["plan_hash"])["ok"] is False


def test_admin_run_is_approved_and_steps_authorized(env, monkeypatch):
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    d = _planned(env, ADMIN)
    gate = register("R-1", d, ADMIN)
    assert gate["state"] == "approved"
    step = d["steps"][0]
    assert authorize("R-1", step["id"], step, d["plan_hash"])["ok"] is True
    changed = {**step, "job": "production/Other-Job"}
    assert authorize("R-1", step["id"], changed, d["plan_hash"])["ok"] is False
    assert authorize("R-1", step["id"], step, "wrong")["ok"] is False


def test_member_run_waits_for_admin_then_runs(env):
    d = _planned(env, MEMBER)
    gate = register("R-2", d, MEMBER)
    assert gate["state"] == "awaiting_approval"
    step = d["steps"][0]
    assert authorize("R-2", step["id"], step, d["plan_hash"])["ok"] is False
    with pytest.raises(Exception):
        decide_gate("R-2", "approve", MEMBER)
    decide_gate("R-2", "approve", ADMIN)
    assert authorize("R-2", step["id"], step, d["plan_hash"])["ok"] is True


def test_kill_switch_blocks_writes(env):
    d = _planned(env, ADMIN)
    register("R-3", d, ADMIN)
    set_system_state({"kill_switch": True}, "admin-1")
    step = d["steps"][0]
    result = authorize("R-3", step["id"], step, d["plan_hash"])
    assert result["ok"] is False and "kill switch" in result["reason"]


def test_unregistered_run_fails_closed(env):
    assert authorize("R-none", 1, {"tool": "jenkins.build"}, "x")["ok"] is False


def test_tokens_are_hashed_single_use_and_post_only(env):
    d = _planned(env, MEMBER)
    register("R-4", d, MEMBER)
    raw = issue_token("R-4", "approve", ADMIN)
    other = issue_token("R-4", "reject", ADMIN)
    assert env["store"].get("approval_tokens_v2", raw) is None  # only the hash is stored
    assert peek_token(raw)["ok"] is True
    gate = consume_token(raw)
    assert gate["state"] == "approved"
    with pytest.raises(Exception):
        consume_token(raw)
    assert peek_token(other)["ok"] is False  # the sibling link stops working


def test_approval_mail_is_html_and_goes_through_outbox(env):
    from app.decide.gates import approval_mail

    d = _planned(env, MEMBER)
    register("R-5", d, MEMBER)
    queued = approval_mail("R-5", [{"user_id": "admin-1", "email": "admin@example.com"}], "https://console.example", {"title": "Deploy"})
    assert len(queued) == 1
    assert env["outbox"].deliver_pending() == 1
    to, subject, text, html = env["sent"][0]
    assert "/approvals/" in text and "<table" in html


def test_outbox_retries_then_fails():
    store = MemoryDocStore()

    def boom(*args):
        raise RuntimeError("smtp down")

    box = Outbox(store=store, sender=boom)
    mail = box.enqueue("a@example.com", "s", "t")
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    for attempt in range(5):
        box.deliver_pending(now + timedelta(hours=attempt + 1))
    row = store.get("mail_outbox", mail["id"])
    assert row["state"] == "failed" and row["attempts"] == 5 and "smtp down" in row["error"]


# Fix loop ---------------------------------------------------------------------------------------------


class FakeModel:
    """Returns scripted diagnoses through with_structured_output, like a LangChain chat model."""

    def __init__(self, diagnoses):
        self.diagnoses = list(diagnoses)

    def with_structured_output(self, schema):
        model = self

        class Runner:
            def invoke(self, messages):
                return schema(**model.diagnoses.pop(0))

        return Runner()


def _failure():
    return {"run_id": "R-9", "step_id": 1, "tool": "vm.status", "args": {"machine": "sprouts-prod-app", "service": "sproutsbackend"}, "system": "vm", "error_class": "unhealthy", "message": "container sproutsbackend exited"}


def test_fix_loop_admin_change_still_waits_for_approval(env):
    """Every change needs an admin's approval, also when an admin started the loop."""
    restart = {"tool": "vm.containers", "args": {"machine": "sprouts-prod-app", "action": "restart", "targets": "sproutsbackend"}, "why": "restart"}
    model = FakeModel([{"cause": "exited", "confidence": 95, "steps": [restart]}])
    fixes = Remediations(store=env["store"], executor=env["executor"], model=model, saver=InMemorySaver(), background=False)
    doc = fixes.start("c1", {"id": "D-x", "constraints": {"failure": _failure(), "service": "sptsbackend"}}, ADMIN)
    assert doc["status"] == "awaiting_approval"
    assert not any(c["tool"] == "vm.containers" for c in env["executor"].calls)
    doc = fixes.answer(doc["id"], True, ADMIN)
    assert doc["status"] == "fixed"
    assert any(c["tool"] == "vm.containers" for c in env["executor"].calls)


def test_fix_loop_admin_runs_at_once_when_the_setting_is_off(env, monkeypatch):
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    restart = {"tool": "vm.containers", "args": {"machine": "sprouts-prod-app", "action": "restart", "targets": "sproutsbackend"}, "why": "restart"}
    model = FakeModel([{"cause": "exited", "confidence": 95, "steps": [restart]}])
    fixes = Remediations(store=env["store"], executor=env["executor"], model=model, saver=InMemorySaver(), background=False)
    doc = fixes.start("c1", {"id": "D-x2", "constraints": {"failure": _failure(), "service": "sptsbackend"}}, ADMIN)
    assert doc["status"] == "fixed"


def test_fix_loop_member_waits_for_review_then_admin(env):
    restart = {"tool": "vm.containers", "args": {"machine": "sprouts-prod-app", "action": "restart", "targets": "sproutsbackend"}}
    model = FakeModel([{"cause": "exited", "confidence": 80, "steps": [restart]}])
    fixes = Remediations(store=env["store"], executor=env["executor"], model=model, saver=InMemorySaver(), background=False)
    doc = fixes.start("c1", {"id": "D-y", "constraints": {"failure": _failure()}}, MEMBER)
    # Below 90%: a person reviews first; an admin cannot approve before that.
    assert doc["status"] == "needs_review" and doc["review"]["items"][0]["confidence"] == 80
    with pytest.raises(Exception):
        fixes.answer(doc["id"], True, ADMIN)
    doc = fixes.review(doc["id"], "confirm", MEMBER)
    assert doc["status"] == "awaiting_approval"
    assert not any(c["tool"] == "vm.containers" for c in env["executor"].calls)
    doc = fixes.answer(doc["id"], True, ADMIN)
    assert doc["status"] == "fixed"


def test_fix_loop_stops_on_same_error_twice(env, monkeypatch):
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    failing = FakeExecutor(lambda step, n: {"ok": step.get("tool") != "vm.status", "summary": "", "error": {"class": "unhealthy", "message": "exited 1"}})
    step = {"tool": "vm.ssh", "args": {"machine": "sprouts-prod-app", "command": "docker start sproutsbackend"}, "confidence": 95}
    model = FakeModel([{"cause": "a", "confidence": 95, "steps": [step]}] * 3)
    fixes = Remediations(store=env["store"], executor=failing, model=model, saver=InMemorySaver(), background=False)
    doc = fixes.start("c1", {"id": "D-z", "constraints": {"failure": _failure()}}, ADMIN)
    assert doc["status"] == "stopped" and "same error" in doc["stop_reason"]
    assert len([r for r in doc["rounds"] if r["outcome"] == "not_fixed"]) == 2


def test_fix_loop_refuses_blocked_commands(env):
    model = FakeModel([{"cause": "x", "confidence": 50, "steps": [{"tool": "vm.ssh", "args": {"machine": "m", "command": "rm -rf / ; echo"}}]}])
    fixes = Remediations(store=env["store"], executor=env["executor"], model=model, saver=InMemorySaver(), background=False)
    doc = fixes.start("c1", {"id": "D-w", "constraints": {"failure": _failure()}}, ADMIN)
    assert doc["status"] == "stopped" and "refused" in doc["stop_reason"]


# API -------------------------------------------------------------------------------------------------


def test_api_decide_and_choose(env, monkeypatch):
    monkeypatch.delenv("OPS_INTERNAL_TOKEN", raising=False)
    from app.main import app

    client = TestClient(app)
    headers = {"x-ops-user": "admin-1", "x-ops-role": "admin"}
    res = client.post("/api/v1/internal/decide", json={"chat_id": "c5", "question": "deploy sprouts backend prod"}, headers=headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["kind"] == "choice"
    res = client.post(f"/api/v1/internal/chats/c5/choices/{body['choice']['choice_id']}", json={"option_id": "o1"}, headers=headers)
    assert res.status_code == 200 and res.json()["kind"] == "plan"
    ctx = client.get("/api/v1/internal/chats/c5/context", headers=headers).json()
    assert ctx["bindings"]["job"]["value"] == "production/SproutsBackend-Prod-Deploy"
    stale = client.put("/api/v1/internal/chats/c5/context", json={"context": ctx}, headers={**headers, "if-match": "0"})
    assert stale.status_code == 412


def test_webhooks_need_token(monkeypatch):
    from app.main import app

    client = TestClient(app)
    monkeypatch.delenv("OPS_WEBHOOK_TOKEN", raising=False)
    assert client.post("/webhooks/jenkins", json={}).status_code == 503
    monkeypatch.setenv("OPS_WEBHOOK_TOKEN", "hook-secret")
    assert client.post("/webhooks/jenkins", json={}, headers={"x-webhook-token": "wrong"}).status_code == 401


def test_internal_routes_need_console_token(monkeypatch):
    from app.main import app

    monkeypatch.setenv("OPS_INTERNAL_TOKEN", "console-secret")
    client = TestClient(app)
    assert client.get("/api/v1/internal/system").status_code == 401
    assert client.get("/api/v1/internal/system", headers={"x-ops-token": "console-secret"}).status_code == 200
