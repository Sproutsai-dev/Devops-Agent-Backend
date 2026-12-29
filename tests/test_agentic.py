"""The agentic layer, end to end with simulated connections: act-observe-replan, self-checks, deploy watch with
rollback, proactive triggers, lessons, grants and the read-only AWS identity. Nothing here reaches a real system."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from langgraph.checkpoint.memory import InMemorySaver

from app.agentic import grants, learning, selfcheck, triggers, watch
from app.decide.remediation import Remediations, set_remediations
from app.decide.store import MemoryDocStore, set_default_store
from scripted_model import ScriptedModel as FakeModel

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}
MEMBER = {"user_id": "member-1", "role": "member", "email": "member@example.com"}
D1 = "sha256:" + "a" * 64
D0 = "sha256:" + "b" * 64


class Console:
    """A simulated console: reads answer from a script, and a change runs only with a matching, unused grant."""

    def __init__(self, store, errors=None, healthy=True, digest=D1, fail_writes=False):
        self.store = store
        self.errors = list(errors or [3])
        self.healthy = healthy
        self.digest = digest
        self.fail_writes = fail_writes
        self.calls: list[tuple[dict, dict]] = []
        self.refused: list[str] = []

    def __call__(self, step, context):
        self.calls.append((step, context))
        tool = step.get("tool")
        if step.get("tier", "T0") != "T0":
            ok, reason = grants.consume(self.store, context.get("grant", ""), step)
            if not ok:
                self.refused.append(reason)
                return {"ok": False, "summary": "", "error": {"class": "refused", "message": reason}}
            if self.fail_writes:
                return {"ok": False, "summary": "", "error": {"class": "failed", "message": "exit 1"}}
            if tool == "jenkins.build" and step["args"].get("digest"):
                self.digest = step["args"]["digest"]
            if tool == "jenkins.set_tag":
                self.tag = step["args"].get("TAG") or step["args"].get("tag")
            return {"ok": True, "summary": f"ran {tool}"}
        if tool == "obs.error_rate":
            value = self.errors.pop(0) if len(self.errors) > 1 else self.errors[0]
            return {"ok": True, "summary": f"error_lines={value} window={step['args'].get('minutes')}m total_lines=500"}
        if tool == "obs.service_health":
            healthy = self.healthy(len(self.calls)) if callable(self.healthy) else self.healthy
            return {"ok": True, "summary": f"Health endpoint: {step['args'].get('service')} matches x and is {'healthy' if healthy else 'degraded'}."}
        if tool == "jenkins.read_config":
            return {"ok": True, "summary": f"Pipeline of {step['args'].get('job')}:\nTAG = '{getattr(self, 'tag', '')}'"}
        if tool == "obs.running_digest":
            return {"ok": True, "summary": f"running_digest={self.digest} on sprouts-prod-app"}
        return {"ok": True, "summary": f"read {tool}"}

    def writes(self):
        return [s for s, _ in self.calls if s.get("tier", "T0") != "T0"]


@pytest.fixture(params=["one agent", "team"])
def store(monkeypatch, request):
    monkeypatch.setenv("AGENT_TEAM", "on" if request.param == "team" else "off")
    # Off in production; what it does when it is on is still tested here.
    monkeypatch.setenv("AGENT_AUTO_INVESTIGATE", "on")
    db = MemoryDocStore()
    set_default_store(db)
    monkeypatch.setenv("AGENT_WATCH_INTERVAL_SECONDS", "0")
    monkeypatch.setenv("AGENT_WATCH_CONSECUTIVE", "2")
    yield db
    set_default_store(None)
    set_remediations(None)


def loops(store, console, model=None):
    fixes = Remediations(store=store, executor=console, model=model, saver=InMemorySaver(), background=False, sleep=lambda s: None)
    set_remediations(fixes)
    return fixes


def failure(tool="vm.status"):
    return {"tool": tool, "args": {"machine": "sprouts-prod-app", "service": "sptsbackend"}, "system": "vm", "error_class": "unhealthy", "message": "container exited", "service": "sptsbackend"}


# Act, observe, re-plan ---------------------------------------------------------------------------------------


def test_one_change_per_round_then_replan_with_the_result(store):
    base = Console(store)
    verifies = {"n": 0}

    def console(step, context):
        # The final read fails once (restarts still climbing), then passes: the loop must re-plan in between.
        if step.get("tool") == "prom.query":
            verifies["n"] += 1
            return {"ok": verifies["n"] > 1, "summary": "restarts=4" if verifies["n"] == 1 else "restarts=0", "error": {"class": "unhealthy", "message": "restarts climbing"}}
        return base(step, context)

    console.writes = base.writes
    restart = {"tool": "vm.containers", "args": {"machine": "sprouts-prod-app", "action": "restart", "targets": "sptsbackend", "service": "sptsbackend"}, "confidence": 95}
    prune = {"tool": "vm.ssh", "args": {"machine": "sprouts-prod-app", "command": "docker start sptsbackend"}, "confidence": 95}
    model = FakeModel([
        {"cause": "exited", "confidence": 95, "steps": [{"tool": "vm.status", "args": {"machine": "sprouts-prod-app", "service": "sptsbackend"}}, restart, prune]},
        {"cause": "still checking", "confidence": 95, "fixed": True, "steps": []},
    ])
    fixes = loops(store, console, model)
    doc = fixes.start("c1", {"id": "D1", "constraints": {"failure": failure("prom.query"), "service": "sptsbackend"}}, ADMIN)
    assert doc["status"] == "awaiting_approval"
    # Only the first change is pending; the second waits until the first one's result is seen.
    assert [s["tool"] for s in doc["pending_steps"] if s["tier"] != "T0"] == ["vm.containers"]
    doc = fixes.answer(doc["id"], True, ADMIN)
    assert [w["tool"] for w in console.writes()] == ["vm.containers"]
    # Self-checks ran after the change and the model saw them in the next round.
    checks = doc["rounds"][0]["results"][-1]["checks"]
    assert any(c["name"].startswith("sptsbackend is running") for c in checks)
    later = "\n".join(model.prompts[1:])
    assert "Checks:" in later and ("held back" in later or doc.get("team"))
    assert doc["status"] == "fixed" and doc["round"] == 2
    assert [r["outcome"] for r in doc["rounds"]] == ["not_fixed", "fixed"]


def test_a_change_without_a_grant_never_runs(store):
    console = Console(store)
    step = {"tool": "vm.containers", "args": {"machine": "sprouts-prod-app", "action": "restart", "targets": "svc"}, "tier": "T1"}
    assert console(step, {"grant": ""})["ok"] is False
    gid = grants.issue(store, "FX-1", step, "admin-1")
    changed = {**step, "args": {**step["args"], "targets": "other"}}
    assert console(changed, {"grant": gid})["ok"] is False  # a different step
    assert console(step, {"grant": gid})["ok"] is True
    assert console(step, {"grant": gid})["ok"] is False  # once only


def test_abort_withdraws_unused_grants(store):
    console = Console(store)
    restart = {"tool": "vm.containers", "args": {"machine": "sprouts-prod-app", "action": "restart", "targets": "svc"}}
    model = FakeModel([{"cause": "x", "confidence": 95, "steps": [restart]}])
    fixes = loops(store, console, model)
    doc = fixes.start("c1", {"id": "D2", "constraints": {"failure": failure()}}, ADMIN)
    doc = fixes.abort(doc["id"], ADMIN)
    assert doc["status"] == "aborted"
    gid = grants.issue(store, doc["id"], {"tool": "vm.ssh", "args": {}}, "admin-1")
    assert grants.revoke_loop(store, doc["id"]) == 1
    assert grants.consume(store, gid, {"tool": "vm.ssh", "args": {}})[0] is False


def test_refused_tools_and_cloud_changes_stop_the_loop(store):
    console = Console(store)
    model = FakeModel([{"cause": "x", "confidence": 99, "steps": [
        {"tool": "aws.call", "args": {"service": "ec2", "operation": "terminate_instances", "params": "{}"}},
        {"tool": "vm.ssh", "args": {"machine": "sprouts-prod-app", "command": "rm -rf / ; echo"}},
    ]}])
    fixes = loops(store, console, model)
    doc = fixes.start("c1", {"id": "D3", "constraints": {"failure": failure()}}, ADMIN)
    assert doc["status"] == "stopped" and "refused" in doc["stop_reason"]
    assert console.writes() == []


# Self-checks -------------------------------------------------------------------------------------------------


def test_deploy_self_checks_include_health_and_digest():
    checks = selfcheck.checks_for({"tool": "jenkins.build", "tier": "T1", "job": "prod/api", "args": {"service": "api", "digest": D1, "repo": "api", "pinned_tag": "GOLD"}})
    kinds = {c["kind"] for c in checks}
    assert {"health", "digest", "error_rate"} <= kinds
    assert all(c["step"]["tier"] == "T0" for c in checks)
    digest = next(c for c in checks if c["kind"] == "digest")
    assert selfcheck.evaluate(digest, {"ok": True, "summary": f"running_digest={D1}"})["ok"] is True
    assert selfcheck.evaluate(digest, {"ok": True, "summary": f"running_digest={D0}"})["ok"] is False
    assert selfcheck.evaluate(digest, {"ok": False, "summary": ""})["ok"] is False


@pytest.mark.parametrize(
    "step,kind",
    [
        ({"tool": "nginx.site", "tier": "T1", "args": {"machine": "sprouts-prod-app", "server_name": "a.example.com"}}, "nginx"),
        ({"tool": "aws.route53_record", "tier": "T1", "args": {"name": "a.example.com", "value": "1.2.3.4"}}, "ok"),
        ({"tool": "vm.certbot", "tier": "T1", "args": {"domain": "a.example.com"}}, "ok"),
        ({"tool": "vm.cron", "tier": "T1", "args": {"machine": "sprouts-prod-app", "name": "backup", "user": "root"}}, "contains"),
        ({"tool": "jenkins.set_tag", "tier": "T1", "job": "prod/api", "args": {"TAG": "1.2.3"}}, "contains"),
        ({"tool": "az.call", "tier": "T1", "args": {"command": "az vm create -g rg -n vm1 --image Ubuntu2204"}}, "ok"),
    ],
)
def test_every_change_kind_gets_a_read_only_check(step, kind):
    checks = selfcheck.checks_for(step)
    assert checks and checks[0]["kind"] == kind and all(c["step"]["tier"] == "T0" for c in checks)


def test_verdict_failed_beats_unknown():
    assert selfcheck.verdict([{"required": True, "ok": True}])["status"] == "verified"
    assert selfcheck.verdict([{"required": True, "ok": None}])["status"] == "unverified"
    assert selfcheck.verdict([{"required": True, "ok": None}, {"required": True, "ok": False}])["status"] == "failed"
    assert selfcheck.verdict([{"required": False, "ok": False}])["status"] == "verified"


def test_a_failed_self_check_means_not_fixed(store, monkeypatch):
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    console = Console(store, healthy=False)
    restart = {"tool": "vm.containers", "args": {"machine": "sprouts-prod-app", "action": "restart", "targets": "svc", "service": "svc"}}
    model = FakeModel([{"cause": "x", "confidence": 95, "steps": [restart]}, {"cause": "x", "confidence": 95, "steps": [restart]}, {"cause": "x", "confidence": 95, "steps": []}])
    console_status = {"n": 0}

    def status_reads(step, context):
        if step.get("tool") == "vm.status":
            console_status["n"] += 1
            return {"ok": True, "summary": "svc Exited (1) 3 seconds ago"}
        return console(step, context)

    fixes = loops(store, status_reads, model)
    doc = fixes.start("c1", {"id": "D4", "constraints": {"failure": failure(), "service": "svc"}}, ADMIN)
    assert doc["status"] == "stopped"
    first = doc["rounds"][0]["results"][0]
    assert first["verified"] == "failed" and first["ok"] is False and "check failed" in first["error"]["message"]


# Deploy watch and rollback ----------------------------------------------------------------------------------


def rollback_steps():
    return [
        {"tool": "jenkins.set_tag", "job": "prod/api", "args": {"TAG": "0.01.28.03", "tag": "0.01.28.03", "service": "api"}},
        {"tool": "jenkins.build", "job": "prod/api", "args": {"TAG": "0.01.28.03", "service": "api", "digest": D0, "repo": "api", "pinned_tag": "0.01.28.03"}},
    ]


def test_watch_rolls_back_on_its_own_when_an_admin_preapproved_it(store):
    console = Console(store, errors=[4, 60, 70, 2], digest=D1)
    fixes = loops(store, console)
    doc = fixes.start_watch({"run_id": "R-1", "service": "api", "digest": D1, "baseline": 4, "rollback": rollback_steps(), "rollback_preapproved": True}, ADMIN)
    assert doc["status"] == "rolled_back", doc.get("stop_reason")
    assert [w["tool"] for w in console.writes()] == ["jenkins.set_tag", "jenkins.build"]
    assert console.refused == []
    # The rollback's own checks ran: the old digest is running again.
    build = doc["rounds"][-1]["results"][-1]
    assert build["verified"] == "verified" and any(c["name"].endswith("runs the approved image") and c["ok"] for c in build["checks"])
    assert doc["watch"]["verdict"]["regressed"] is True
    lesson = store.get("incident_lessons", "deploy:api")
    assert lesson and lesson["outcomes"].get("rolled_back") == 1


def test_watch_rollback_waits_for_an_admin_without_preapproval(store):
    console = Console(store, errors=[60, 70])
    fixes = loops(store, console)
    doc = fixes.start_watch({"run_id": "R-2", "service": "api", "baseline": 5, "rollback": rollback_steps()}, MEMBER)
    assert doc["status"] == "awaiting_approval"
    assert [s["tool"] for s in doc["pending_steps"]] == ["jenkins.set_tag", "jenkins.build"]
    assert console.writes() == []
    doc = fixes.answer(doc["id"], True, ADMIN)
    assert doc["status"] == "rolled_back"


def test_member_cannot_preapprove_a_rollback(store):
    fixes = loops(store, Console(store, errors=[60, 70]))
    doc = fixes.start_watch({"service": "api", "baseline": 5, "rollback": rollback_steps(), "rollback_preapproved": True}, MEMBER)
    assert doc["status"] == "awaiting_approval"


def test_watch_healthy_deploy_ends_healthy(store):
    console = Console(store, errors=[5, 6, 4, 7])
    fixes = loops(store, console)
    doc = fixes.start_watch({"service": "api", "baseline": 5, "rollback": rollback_steps(), "rollback_preapproved": True}, ADMIN)
    assert doc["status"] == "healthy" and console.writes() == []
    assert learning.recall(store, {"kind": "deploy", "service": "api"})["runs"] == 1


def test_watch_without_rollback_reports_regressed(store):
    fixes = loops(store, Console(store, errors=[80, 90]))
    doc = fixes.start_watch({"service": "api", "baseline": 3}, ADMIN)
    assert doc["status"] == "regressed" and "person must act" in doc["stop_reason"]


def test_judge_needs_consecutive_readings():
    assert watch.judge(5, [{"errors": 100}, {"errors": 5}, {"errors": 6}])["regressed"] is False
    assert watch.judge(5, [{"errors": 100}, {"errors": 120}])["regressed"] is True
    assert watch.judge(5, [{"errors": 1, "healthy": False}, {"errors": 1, "healthy": False}])["regressed"] is True
    assert watch.judge(None, [{"errors": None, "healthy": None}])["verified"] is False


def test_loop_deploy_is_watched_before_it_counts_as_fixed(store, monkeypatch):
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    console = Console(store, errors=[2, 3, 2, 3], digest=D0)
    deploy = {"tool": "jenkins.build", "job": "production/SproutsBackend-Prod-Deploy", "args": {"service": "api", "digest": D1, "repo": "api", "pinned_tag": "GOLD"}, "confidence": 95}
    model = FakeModel([{"cause": "old image", "confidence": 95, "steps": [deploy]}])
    fixes = loops(store, console, model)
    doc = fixes.start("c1", {"id": "D5", "constraints": {"failure": {**failure(), "service": "api"}, "service": "api"}}, ADMIN)
    assert doc["status"] == "fixed"
    assert doc["watch"]["baseline"] is not None and doc["watch"]["verdict"]["regressed"] is False
    assert any(c["name"].endswith("runs the approved image") and c["ok"] for c in doc["rounds"][0]["results"][0]["checks"])


# Learning ---------------------------------------------------------------------------------------------------


def test_lessons_are_recalled_and_shape_the_next_plan(store):
    incident = {"kind": "alert", "alertname": "HighErrorRate", "service": "api"}
    restart = {"tool": "vm.containers", "args": {"machine": "sprouts-prod-app", "action": "restart", "targets": "api"}}
    clear = {"tool": "vm.ssh", "args": {"machine": "sprouts-prod-app", "command": "docker restart redis"}}
    for _ in range(2):
        learning.record(store, incident, [{**restart, "ok": False, "error": "still failing"}, {**clear, "ok": True}], "fixed", cause="redis connection pool exhausted")
    found = learning.recall(store, incident)
    assert found["exact"] and found["runs"] == 2 and found["worked"][0]["tool"] == "vm.ssh"
    assert found["avoid"][0]["tool"] == "vm.containers"
    block = learning.prompt_block(found)
    assert "AVOID" in block and "redis connection pool" in block
    # Another service with the same alert sees the lesson as related.
    assert learning.recall(store, {**incident, "service": "web"})["runs"] == 2
    # The planner gets the block for a question about the service.
    assert "HighErrorRate" in learning.lessons_for_question(store, "why is api slow", "api")


def test_an_action_that_kept_failing_is_reviewed_first(store):
    incident = {"kind": "alert", "alertname": "Down", "service": "svc"}
    restart = {"tool": "vm.containers", "args": {"machine": "sprouts-prod-app", "action": "restart", "targets": "svc"}}
    learning.record(store, incident, [{**restart, "ok": False}], "stopped")
    learning.record(store, incident, [{**restart, "ok": False}], "stopped")
    console = Console(store)
    model = FakeModel([{"cause": "down", "confidence": 99, "steps": [{**restart, "confidence": 99}]}])
    fixes = loops(store, console, model)
    doc = fixes.start_investigation(incident, "Alert Down on svc")
    assert doc["status"] == "needs_review"
    assert "failed 2 times" in doc["review"]["items"][0]["reason"]
    assert "Past runs" in model.prompts[0]


def test_console_runs_are_learned(store):
    saved = learning.learn_from_console_run(store, {"service": "api", "workflow": "single_service_release", "state": "failed", "steps": [{"tool": "jenkins.build", "job": "prod/api", "args": {"service": "api"}, "status": "failed", "summary": "FAILURE"}]})
    assert saved["id"] == "deploy:api" and saved["outcomes"]["failed"] == 1


# Proactive triggers -----------------------------------------------------------------------------------------


def test_alert_and_build_payloads_normalize():
    alerts = triggers.from_alertmanager({"alerts": [
        {"status": "firing", "labels": {"alertname": "HighErrorRate", "service": "api", "severity": "critical"}, "annotations": {"summary": "5xx up"}},
        {"status": "resolved", "labels": {"alertname": "X", "severity": "critical"}},
        {"status": "firing", "labels": {"alertname": "Info", "severity": "info"}},
    ]})
    assert [a["alertname"] for a in alerts] == ["HighErrorRate"]
    builds = triggers.from_jenkins({"name": "prod/api", "build": {"number": 12, "phase": "COMPLETED", "status": "FAILURE", "full_url": "http://j/12"}})
    assert builds[0]["job"] == "prod/api" and builds[0]["build"] == "12"
    assert triggers.from_jenkins({"name": "prod/api", "build": {"number": 12, "phase": "STARTED"}}) == []
    assert triggers.from_jenkins({"job": "prod/api", "build": 3, "result": "SUCCESS"}) == []


def test_triggers_open_one_investigation_per_cooldown(store):
    opened, told = [], []

    def starter(incident, title, fp):
        opened.append(title)
        return {"id": f"IN-{len(opened)}"}

    incidents = triggers.from_jenkins({"job": "prod/api", "build": 7, "result": "FAILURE"})
    first = triggers.handle(incidents, store=store, starter=starter, notify=told.append)
    again = triggers.handle(incidents, store=store, starter=starter, notify=told.append)
    assert first[0]["action"] == "opened" and again[0]["action"] == "deduplicated"
    assert len(opened) == 1 and told[0]["kind"] == "investigation"


def test_triggers_can_be_turned_off(store, monkeypatch):
    monkeypatch.delenv("AGENT_AUTO_INVESTIGATE")
    out = triggers.handle(triggers.from_jenkins({"job": "a", "build": 1, "result": "FAILURE"}), store=store, starter=lambda *a: {"id": "x"}, notify=lambda e: None)
    assert out[0]["action"] == "ignored"


def test_investigation_reads_then_reports_without_changing_anything(store):
    console = Console(store)
    model = FakeModel([
        {"cause": "checking", "confidence": 60, "steps": [{"tool": "logs.search", "args": {"service": "api", "query": "timeout"}}]},
        {"cause": "Upstream payment API timed out; it recovered on its own.", "confidence": 85, "fixed": True, "summary": "The 5xx spike came from upstream timeouts and has stopped."},
    ])
    fixes = loops(store, console, model)
    incident = triggers.from_alertmanager({"alerts": [{"status": "firing", "labels": {"alertname": "HighErrorRate", "service": "api", "severity": "warning"}}]})[0]
    doc = fixes.start_investigation(incident, "Alert HighErrorRate on api")
    assert doc["status"] == "investigated" and "upstream" in doc["stop_reason"].lower()
    # The single agent reads in one round and reports in the next; the team's research comes back in the same round.
    assert console.writes() == [] and doc["round"] == (1 if doc.get("team") else 2)
    assert store.get("incident_lessons", "alert:HighErrorRate:api")["runs"] == 1


def test_poll_once_turns_console_reads_into_investigations(store):
    def execute(step, context):
        if step["tool"] == "jenkins.recent_failures":
            return {"ok": True, "summary": "Failed builds:\n" + json.dumps({"job": "prod/api", "build": 9, "result": "FAILURE"})}
        return {"ok": True, "summary": "Firing alerts:\n" + json.dumps({"labels": {"alertname": "DiskFull", "severity": "critical", "instance": "vm1"}, "annotations": {}})}

    got = triggers.poll_once(execute, store=store, starter=lambda i, t, f: {"id": "IN-1"}, notify=lambda e: None)
    assert sorted(o["title"].split(":")[0] for o in got) == ["Alert DiskFull", "Jenkins prod/api #9 failed"]


def test_webhooks_open_investigations(store, monkeypatch):
    monkeypatch.setenv("OPS_WEBHOOK_TOKEN", "hook")
    console = Console(store)
    loops(store, console, None)
    monkeypatch.setattr(triggers, "notify_console", lambda event: None)
    from app.main import app

    client = TestClient(app)
    res = client.post("/webhooks/jenkins", json={"job": "prod/api", "build": 4, "result": "FAILURE"}, headers={"x-webhook-token": "hook"})
    assert res.status_code == 200 and res.json()["investigations"][0]["action"] == "opened"
    rid = res.json()["investigations"][0]["remediation_id"]
    assert store.get("remediations", rid)["mode"] == "investigate"
    assert client.post("/webhooks/jenkins", json={}, headers={"x-webhook-token": "wrong"}).status_code == 401


# API ---------------------------------------------------------------------------------------------------------


def test_agent_routes(store, monkeypatch):
    monkeypatch.delenv("OPS_INTERNAL_TOKEN", raising=False)
    loops(store, Console(store, errors=[5]))
    from app.main import app

    client = TestClient(app)
    admin = {"x-ops-user": "admin-1", "x-ops-role": "admin"}
    member = {"x-ops-user": "member-1", "x-ops-role": "member"}
    step = {"tool": "vm.containers", "tier": "T1", "args": {"targets": "a"}}
    gid = grants.issue(store, "FX-9", step, "admin-1")
    assert client.post("/api/v1/internal/agent/grants/consume", json={"grant": gid, "step": step}, headers=admin).json()["ok"] is True
    assert client.post("/api/v1/internal/agent/grants/consume", json={"grant": gid, "step": step}, headers=admin).json()["ok"] is False
    assert client.post("/api/v1/internal/agent/watch", json={"service": "api", "rollback_preapproved": True}, headers=member).status_code == 403
    watched = client.post("/api/v1/internal/agent/watch", json={"service": "api", "baseline": 5}, headers=admin).json()
    assert watched["status"] == "healthy"
    assert client.get("/api/v1/internal/agent/loops?mode=watch", headers=admin).json()["loops"][0]["id"] == watched["id"]
    learned = client.post("/api/v1/internal/agent/learn", json={"run": {"service": "api", "state": "succeeded", "steps": [{"tool": "obs.service_health", "status": "succeeded"}]}}, headers=admin).json()
    assert learned["ok"]
    assert client.get("/api/v1/internal/agent/lessons", headers=admin).json()["lessons"]
    assert client.get("/api/v1/internal/agent/status", headers=admin).json()["review_threshold"] == 90


# AWS read-only -----------------------------------------------------------------------------------------------


def test_aws_read_tiers():
    from app.connectors.aws import tier

    assert tier("logs", "filter_log_events")[0] == "T0"
    assert tier("cloudtrail", "lookup_events")[0] == "T0"
    assert tier("codebuild", "batch_get_projects")[0] == "T0"
    assert tier("dynamodb", "scan")[0] == "T1"
    assert tier("sqs", "receive_message")[0] == "T1"
    assert tier("ec2", "get_password_data")[0] == "T3"
    assert tier("ec2", "describe_instances")[0] == "T0"


def test_reads_use_the_read_only_identity_and_changes_the_ops_identity(monkeypatch):
    from app.connectors import aws

    used = []

    class Client:
        def __init__(self, who):
            self.who = who

        def describe_instances(self, **kw):
            used.append(("describe", self.who))
            return {"Reservations": []}

        def start_instances(self, **kw):
            used.append(("start", self.who))
            return {}

    class Sess:
        def __init__(self, who):
            self.who = who

        def client(self, name, region_name=None, **kw):
            return Client(self.who)

    monkeypatch.setattr(aws, "readonly_session", lambda force=False: Sess("readonly"))
    monkeypatch.setattr(aws, "session", lambda force=False: Sess("ops"))
    assert aws.call("ec2", "describe_instances", {}, "us-east-1")["ok"]
    assert aws.call("ec2", "start_instances", {"InstanceIds": ["i-1"]}, "us-east-1")["ok"]
    assert used == [("describe", "readonly"), ("start", "ops")]
    assert aws.call("ec2", "start_instances", {}, "us-east-1", read_only=True)["ok"] is False
    monkeypatch.setattr(aws, "session", lambda force=False: None)
    refused = aws.call("ec2", "start_instances", {}, "us-east-1")
    assert refused["ok"] is False and "read-only" in refused["summary"]


def test_loop_aws_reads_run_in_the_backend(store, monkeypatch):
    from app.connectors import aws

    seen = []
    monkeypatch.setattr(aws, "call", lambda service, operation, params=None, region="", client_factory=None, read_only=False: seen.append((service, operation, read_only)) or {"ok": True, "summary": "AWS answered", "data": {}})
    console = Console(store)
    model = FakeModel([
        {"cause": "checking", "confidence": 90, "steps": [{"tool": "aws.call", "args": {"service": "ec2", "operation": "describe_instances", "params": "{}", "region": "all"}}]},
        {"cause": "fine", "confidence": 90, "fixed": True},
    ])
    fixes = loops(store, console, model)
    doc = fixes.start_investigation({"kind": "alert", "alertname": "EC2Status", "service": ""}, "Alert EC2Status")
    assert doc["status"] == "investigated" and seen == [("ec2", "describe_instances", True)]
    assert not any(s.get("tool") == "aws.call" for s, _ in console.calls)


# An alert that keeps firing is one problem ---------------------------------------------------------------------


def _alert(instance="vm1", started="2026-12-29T08:00:00Z", severity="warning"):
    return {"status": "firing", "labels": {"alertname": "HighCPU", "service": "api", "instance": instance, "severity": severity}, "startsAt": started}


def _opener(store):
    opened = []

    def fire(*alerts):
        incidents = triggers.from_alertmanager({"alerts": list(alerts)})
        return [o["action"] for o in triggers.handle(incidents, store=store, starter=lambda i, t, f: opened.append(t) or {"id": f"IN-{len(opened)}"}, notify=lambda e: None)]

    return fire


def _age(store, minutes, seen=False):
    """Move the last investigation, and with seen the last sighting of the alert too, into the past."""
    from datetime import datetime, timedelta, timezone

    past = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    for row in store.find("agent_triggers", {}):
        firing = [{**item, "seen_at": past} for item in row["firing"]] if seen else row["firing"]
        store.put("agent_triggers", row["id"], {**row, "last_opened_at": past, "firing": firing})


def test_an_alert_that_keeps_firing_is_not_investigated_again(store):
    fire = _opener(store)
    assert fire(_alert()) == ["opened"]
    for _ in range(5):
        _age(store, 45)
        assert fire(_alert()) == ["deduplicated"]
    # Still the same firing after the agent was away for hours.
    _age(store, 600, seen=True)
    assert fire(_alert()) == ["deduplicated"]


def test_an_alert_that_ended_and_fires_anew_is_investigated(store):
    fire = _opener(store)
    fire(_alert())
    _age(store, 120, seen=True)
    assert fire(_alert(started="2026-12-29T14:00:00Z")) == ["opened"]


def test_a_flapping_alert_is_not_investigated_every_cooldown(store):
    fire = _opener(store)
    fire(_alert())
    _age(store, 45)
    assert fire(_alert(started="2026-12-29T08:40:00Z")) == ["deduplicated"]


def test_another_server_or_a_higher_severity_is_still_investigated(store):
    fire = _opener(store)
    assert fire(_alert("vm1"), _alert("vm2")) == ["opened", "deduplicated"]
    _age(store, 45)
    assert fire(_alert("vm1"), _alert("vm2")) == ["deduplicated", "deduplicated"]
    # vm3 joins during the cooldown, and is looked at once that is over.
    _age(store, 5)
    assert fire(_alert("vm3")) == ["deduplicated"]
    _age(store, 45)
    assert fire(_alert("vm1"), _alert("vm3")) == ["deduplicated", "opened"]
    _age(store, 45)
    assert fire(_alert("vm1", severity="critical")) == ["opened"]


def test_an_investigation_cut_off_by_a_restart_is_opened_again(store):
    fire = _opener(store)
    fire(_alert())
    store.put("remediations", "IN-1", {"status": "stopped", "interrupted": True})
    _age(store, 45)
    assert fire(_alert()) == ["opened"]


def test_a_job_that_fails_again_is_investigated_after_the_cooldown(store):
    def fail(build):
        return triggers.handle(triggers.from_jenkins({"job": "prod/api", "build": build, "result": "FAILURE"}), store=store, starter=lambda *a: {"id": "IN-1"}, notify=lambda e: None)[0]["action"]

    assert fail(1) == "opened"
    _age(store, 45)
    assert fail(2) == "opened"


def test_alerts_are_told_and_nothing_is_investigated_unless_it_is_turned_on(store, monkeypatch):
    monkeypatch.delenv("AGENT_AUTO_INVESTIGATE")
    monkeypatch.setenv("OPS_WEBHOOK_TOKEN", "hook")
    monkeypatch.setenv("AGENT_PROACTIVE", "on")  # the old switch, still set where the Jenkins job was not updated
    told = []
    monkeypatch.setattr(triggers, "notify_console", told.append)
    from app.main import app

    client = TestClient(app)
    alert = {"status": "firing", "labels": {"alertname": "HostDiskSpaceLow", "instance": "vm1", "severity": "info"}, "annotations": {"summary": "8% left"}, "startsAt": "x"}
    res = client.post("/webhooks/alertmanager", json={"status": "firing", "alerts": [alert]}, headers={"x-webhook-token": "hook"})
    assert res.status_code == 200 and [o["action"] for o in res.json()["investigations"]] in ([], ["ignored"])
    build = client.post("/webhooks/jenkins", json={"job": "prod/api", "build": 4, "result": "FAILURE"}, headers={"x-webhook-token": "hook"})
    assert build.json()["investigations"][0]["action"] == "ignored"
    assert told == [{"kind": "alerts", "alerts": [{k: alert[k] for k in ("status", "labels", "annotations")}]}]
    assert store.find("remediations", {}) == [] and triggers.start_poller() is False
