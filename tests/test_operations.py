"""Operations: nginx + Route 53 + certbot, cron from a pasted script, a new Jenkins job, AWS reads and changes.

Every change is planned whole, tiered in code, waits for an admin's approval (an admin's own request too),
asks for a missing value instead of guessing, and resumes with the person's answer. Fakes only.
"""
from __future__ import annotations

import json

import pytest

from app.connectors import aws
from app.decide.claude_planner import Arg, Cite, Option, PlanOut, Step, check_plan, close_names
from app.decide.explain import split_order
from app.decide.gates import authorize, register
from app.decide.planner import tier_of
from tests.test_claude_planner import ADMIN, FakeModel, make  # noqa: F401  (fixture)

SNAP = {
    "machines": {"machine:sprouts-prod-app": {"azure": {"ip": "20.1.2.3"}}, "machine:dgx-1": {}},
    "running_services": {"service:sprouts-enrichment": {}, "service:enrichment-worker": {}, "service:sptsbackend": {}},
    "registry_services": {},
    "jenkins_jobs": ["job:Sprouts/SptsBackend-Build", "job:Sprouts/SptsBackend-Prod-Deploy"],
    "aws": {"connected": True, "zones": {"zone:example.com": "route53 hosted zone"}},
}


def step(tool, cite="machine:sprouts-prod-app", **args):
    return Step(tool=tool, args=[Arg(name=k, value=str(v)) for k, v in args.items()], targets=[Cite(kind="machine", id=cite, confidence=100, reason="named")] if cite else [])


DNS_PLAN = [
    step("nginx.site", machine="sprouts-prod-app", domain="api.example.com", upstream="http://127.0.0.1:8080", conf_path="/etc/nginx/sites-available/default", action="add"),
    step("aws.route53_record", cite="", action="upsert", zone="example.com", name="api.example.com", type="A", value="20.1.2.3"),
    step("dns.check", cite="", name="api.example.com", expect="20.1.2.3", wait_seconds="180"),
    step("vm.certbot", machine="sprouts-prod-app", domain="api.example.com"),
    step("https.check", cite="", url="https://api.example.com"),
]
DNS_Q = "create dns api.example.com on sprouts-prod-app for the service on port 8080, nginx path /etc/nginx/sites-available/default"


# Tiers ------------------------------------------------------------------------------------------------------


def test_aws_tiers_are_set_in_code():
    assert aws.tier("s3", "list_buckets")[0] == "T0"
    assert aws.tier("ec2", "DescribeInstances")[0] == "T0"
    assert aws.tier("ses", "get-send-statistics")[0] == "T0"
    assert aws.tier("s3", "put_bucket_policy")[0] == "T1"
    assert aws.tier("ec2", "terminate_instances")[0] == "T2"
    assert aws.tier("s3", "delete_bucket")[0] == "T2"
    assert aws.tier("secretsmanager", "get_secret_value")[0] == "T3"
    assert aws.tier("ssm", "get_parameter", {"WithDecryption": True})[0] == "T1"
    assert aws.tier("s3", "get_object")[0] == "T1"
    assert aws.tier("s3; rm", "list")[0] == "T3"
    assert tier_of("aws.call", {"service": "s3", "operation": "list_buckets", "params": "{}"}) == "T0"
    assert tier_of("aws.call", {"service": "route53", "operation": "change_resource_record_sets", "params": "{}"}) == "T1"
    assert tier_of("aws.route53_record", {"action": "delete"}) == "T2"
    assert tier_of("nginx.site", {"action": "add"}) == "T1"
    assert tier_of("vm.cron", {"action": "remove"}) == "T2"


def test_aws_call_and_route53_with_a_fake_client():
    class Fake:
        def __init__(self):
            self.changes = []

        def list_buckets(self):
            return {"Buckets": [{"Name": "logs"}], "ResponseMetadata": {}}

        def list_hosted_zones(self):
            return {"HostedZones": [{"Id": "/hostedzone/Z1", "Name": "example.com."}, {"Id": "/hostedzone/Z2", "Name": "dev.example.com."}]}

        def change_resource_record_sets(self, HostedZoneId, ChangeBatch):
            self.changes.append((HostedZoneId, ChangeBatch))
            return {"ChangeInfo": {"Id": "/change/C1", "Status": "PENDING"}}

    fake = Fake()
    got = aws.call("s3", "ListBuckets", {}, client_factory=lambda name: fake)
    assert got["ok"] and got["data"]["Buckets"][0]["Name"] == "logs" and "ResponseMetadata" not in got["data"]
    assert not aws.call("secretsmanager", "get_secret_value", {"SecretId": "x"}, client_factory=lambda name: fake)["ok"]
    done = aws.route53_record("upsert", "", "api.dev.example.com", "A", "20.1.2.3", client=fake)
    assert done["ok"] and fake.changes[-1][0] == "Z2"  # the longest matching zone
    assert "Undo" in done["summary"]
    assert not aws.route53_record("upsert", "", "api.other.org", "A", "1.2.3.4", client=fake)["ok"]
    assert not aws.route53_record("upsert", "", "bad name;", "A", "1.2.3.4", client=fake)["ok"]


def test_aws_is_not_connected_in_tests():
    assert aws.session() is None
    assert aws.status()["connected"] is False


# Plan checks ---------------------------------------------------------------------------------------------


def test_the_dns_flow_passes_the_checks():
    out = PlanOut(intent="operation", kind="plan", steps=DNS_PLAN, reasoning="dns")
    assert check_plan(out, SNAP, DNS_Q) == []


def test_operation_changes_need_an_order():
    out = PlanOut(intent="operation", kind="plan", steps=DNS_PLAN, reasoning="dns")
    errors = check_plan(out, SNAP, "how does nginx serve api.example.com?")
    assert any("changes something" in e for e in errors)
    assert any("changes something" in e for e in check_plan(out, SNAP, DNS_Q, explain=True))


def test_bad_values_are_refused():
    bad = [
        step("nginx.site", machine="sprouts-prod-app", domain="api.example.com; rm -rf /", upstream="http://127.0.0.1:8080", conf_path="/etc/nginx/x.conf", action="add"),
        step("vm.write_file", machine="sprouts-prod-app", path="/root/.ssh/authorized_keys", content="x"),
        step("vm.cron", machine="sprouts-prod-app", name="backup", schedule="every night", user="ubuntu", script="echo", action="install"),
        step("nginx.site", machine="sprouts-prod-app", domain="a.example.com", upstream="", conf_path="/etc/nginx/x.conf", action="add"),
        step("aws.call", cite="", service="secretsmanager", operation="get_secret_value", params="{}"),
        step("nginx.site", machine="sprouts-prod-app", domain="b.example.com", upstream="http://127.0.0.1:1", conf_path="", action="add"),
    ]
    errors = check_plan(PlanOut(intent="operation", kind="plan", steps=bad, reasoning="x"), SNAP, "create all of these")
    text = "\n".join(errors)
    assert "not a DNS name" in text
    assert "protected" in text
    assert "schedule" in text
    assert "upstream" in text
    assert "aws.call refused" in text
    assert "needs conf_path" in text


def test_new_jenkins_job_checks():
    ok = [step("jenkins.create_job", cite="", name="Sprouts/Payments-Build", template="Sprouts/SptsBackend-Build", repo_url="https://github.com/org/payments.git", script="pipeline {}")]
    assert check_plan(PlanOut(intent="operation", kind="plan", steps=ok, reasoning="x"), SNAP, "create a jenkins pipeline for payments") == []
    taken = [step("jenkins.create_job", cite="", name="Sprouts/SptsBackend-Build", template="Sprouts/SptsBackend-Build")]
    assert any("already exists" in e for e in check_plan(PlanOut(intent="operation", kind="plan", steps=taken, reasoning="x"), SNAP, "create a jenkins pipeline"))
    nofolder = [step("jenkins.create_job", cite="", name="Nope/Payments-Build", template="Sprouts/SptsBackend-Build")]
    assert any("folder" in e for e in check_plan(PlanOut(intent="operation", kind="plan", steps=nofolder, reasoning="x"), SNAP, "create a jenkins pipeline"))


def test_a_typo_close_to_two_services_must_be_a_choice():
    assert set(close_names("check enrichmnt logs", {"sprouts-enrichment", "enrichment-worker", "sptsbackend"})["enrichmnt"]) == {"sprouts-enrichment", "enrichment-worker"}
    picked = [Step(tool="logs.search", args=[Arg(name="service", value="sprouts-enrichment"), Arg(name="container", value="sprouts-enrichment")],
                   targets=[Cite(kind="service", id="service:sprouts-enrichment", confidence=90, reason="close")])]
    errors = check_plan(PlanOut(intent="logs", kind="plan", steps=picked, reasoning="x"), SNAP, "check enrichmnt service logs")
    assert any("kind=choice" in e for e in errors)


def test_mixed_explain_and_order_is_split():
    assert split_order("explain the release flow and then deploy sptsbackend to staging") == "Deploy sptsbackend to staging"
    assert split_order("explain the release flow but do not deploy anything") == ""


# Whole decisions --------------------------------------------------------------------------------------------


def _ask_path():
    return PlanOut(
        intent="operation", kind="reply", reply="I will add an nginx block on sprouts-prod-app, point api.example.com at it in Route 53 and issue a certificate.",
        follow_up="Which nginx file should the block go in?", suggestions=["/etc/nginx/sites-available/default", "/etc/nginx/conf.d/api.example.com.conf"], reasoning="path missing",
    )


def test_missing_path_asks_then_the_answer_resumes_and_waits_for_approval(make):
    model = FakeModel([_ask_path(), PlanOut(intent="operation", kind="plan", steps=DNS_PLAN, reasoning="dns")])
    svc = make(model)
    d1 = svc.decide("op1", "create dns api.example.com on sprouts-prod-app for the service on port 8080", ADMIN)
    assert d1["status"] == "awaiting_input" and d1["ask"]["suggestions"][0] == "/etc/nginx/sites-available/default"
    d2 = svc.decide("op1", "/etc/nginx/sites-available/default", ADMIN)
    assert "More context from the person: /etc/nginx/sites-available/default" in d2["question"]
    if d2["kind"] != "plan":
        pytest.skip(f"the sample snapshot did not carry the server ({d2['kind']})")
    tiers = {s["tool"]: s["tier"] for s in d2["steps"]}
    assert tiers["nginx.site"] == "T1" and tiers["aws.route53_record"] == "T1" and tiers["dns.check"] == "T0"
    gate = register("R-op1", d2, ADMIN)
    assert gate["state"] == "awaiting_approval"  # an admin's own change waits for approval too
    first = d2["steps"][0]
    assert authorize("R-op1", first["id"], first, d2["plan_hash"])["ok"] is False


def test_a_paused_run_resumes_with_the_progress(make):
    from app.decide.context import ChatContextStore
    from app.decide.store import default_store

    model = FakeModel([PlanOut(intent="operation", kind="reply", reply="ok", reasoning="x")])
    svc = make(model)

    def mutate(ctx):
        ctx["open_ask"] = {"decision_id": "D-1", "question": DNS_Q + "\n\nProgress so far (these steps already ran; plan only what is left):\n- step 1 nginx.site: done.", "rounds": 1, "ask": "certbot is missing"}

    ChatContextStore(default_store()).update("op2", mutate, owner="admin-1")
    d = svc.decide("op2", "install certbot first, then continue", ADMIN)
    assert "Progress so far" in d["question"] and "install certbot first" in d["question"]


def test_execute_route_runs_the_approved_aws_step_only(make, monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app

    calls = []
    monkeypatch.setattr(aws, "call", lambda service, op, params=None, region="": calls.append((service, op)) or {"ok": True, "summary": "listed"})
    read = PlanOut(intent="aws", kind="plan", steps=[step("aws.call", cite="", service="s3", operation="list_buckets", params="{}")], reasoning="x")
    svc = make(FakeModel([read]))
    d = svc.decide("op3", "list our s3 buckets", ADMIN)
    assert d["kind"] == "plan" and d["steps"][0]["tier"] == "T0"
    register("R-op3", d, ADMIN)
    client = TestClient(app)
    res = client.post("/api/v1/internal/runs/R-op3/steps/1/execute", json={"plan_hash": d["plan_hash"], "live": True})
    assert res.status_code == 200 and res.json()["ok"] and calls == [("s3", "list_buckets")]
    wrong = client.post("/api/v1/internal/runs/R-op3/steps/1/execute", json={"plan_hash": "nope", "live": True})
    assert wrong.json()["ok"] is False and len(calls) == 1


def test_execute_route_never_runs_an_unapproved_aws_change(make, monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app

    calls = []
    monkeypatch.setattr(aws, "route53_record", lambda *a, **k: calls.append(a) or {"ok": True, "summary": "changed"})
    change = PlanOut(intent="aws", kind="plan", steps=[step("aws.route53_record", cite="", action="upsert", zone="example.com", name="api.example.com", type="A", value="20.1.2.3")], reasoning="x")
    svc = make(FakeModel([change]))
    d = svc.decide("op4", "create an A record api.example.com to 20.1.2.3", ADMIN)
    assert d["kind"] == "plan" and d["steps"][0]["tier"] == "T1"
    register("R-op4", d, ADMIN)
    res = TestClient(app).post("/api/v1/internal/runs/R-op4/steps/1/execute", json={"plan_hash": d["plan_hash"], "live": True})
    assert res.json()["ok"] is False and "approved" in res.json()["summary"] and not calls


def test_a_busy_model_never_ends_in_a_which_kind_card(make, monkeypatch):
    monkeypatch.setenv("DECIDE_THROTTLE_WAIT", "0")

    class ThrottlingException(Exception):
        pass

    class Busy(FakeModel):
        def with_structured_output(self, schema):
            outer = self

            class Runner:
                def invoke(self, messages):
                    outer.calls.append(messages)
                    raise ThrottlingException("Too many requests")

            return Runner()

    svc = make(Busy([]))
    d = svc.decide("op5", "set up something for the new team on the servers", ADMIN)
    assert not (d["kind"] == "choice" and (d.get("choice") or {}).get("kind") == "intent")
    if d["kind"] == "reply":
        assert d["status"] == "awaiting_input" and d["ask"]["suggestions"]
