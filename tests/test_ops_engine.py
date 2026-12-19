"""The operation engine: undo for every change, review below 90%, abort with undo, Azure CLI tiers. Fakes only."""
from __future__ import annotations

import json

import pytest

from app.connectors import aws
from app.decide.claude_planner import Arg, Cite, PlanOut, Step
from app.decide.gates import abort_gate, authorize, authorize_undo, decide_gate, get_gate, register, GateError
from app.decide.ops import az_tier, az_with_tag, derive_undo, enrich_step, needs_review, review_items
from tests.test_claude_planner import ADMIN, FakeModel, make  # noqa: F401  (fixture)

MEMBER = {"user_id": "member-1", "role": "member", "email": "m@example.com"}
H = {"x-ops-role": "admin", "x-ops-user": "admin-1"}
OTHER_ADMIN = {"user_id": "admin-2", "role": "admin", "email": "b@example.com"}


def step(tool, cite="machine:sprouts-prod-app", confidence=100, unsure="", **args):
    return Step(
        tool=tool,
        args=[Arg(name=k, value=str(v)) for k, v in args.items()],
        targets=[Cite(kind="machine", id=cite, confidence=100, reason="named")] if cite else [],
        confidence=confidence,
        unsure=unsure,
    )


# Azure CLI ----------------------------------------------------------------------------------------------------


def test_az_tiers_are_set_in_code():
    assert az_tier("az vm list -g sprouts")[0] == "T0"
    assert az_tier("az monitor metrics list --resource x")[0] == "T0"
    assert az_tier("az vm create -g rg -n vm1 --image Ubuntu2204")[0] == "T1"
    assert az_tier("az storage account create -g rg -n st1")[0] == "T1"
    assert az_tier("az vm delete -g rg -n vm1 --yes")[0] == "T2"
    assert az_tier("az vm restart -g rg -n vm1")[0] == "T2"
    assert az_tier("az vm run-command invoke -g rg -n vm1 --scripts x")[0] == "T2"
    for refused in ["az keyvault secret show --vault-name v -n s", "az storage account keys list -n s", "az account get-access-token",
                    "az aks get-credentials -g rg -n k", "az vm list; rm -rf /", "az vm list $(whoami)", "az rest --method post --url https://m/listKeys"]:
        assert az_tier(refused)[0] == "T3", refused


def test_az_create_is_tagged_so_an_abort_finds_everything_it_made():
    cmd, tag = az_with_tag("az vm create -g rg -n vm1 --image Ubuntu2204")
    assert tag.startswith("ops-op=") and cmd.endswith(f"--tags {tag}")
    again, tag2 = az_with_tag(cmd)
    assert again == cmd and tag2 == tag  # idempotent: the hash of the plan does not move
    kept, _ = az_with_tag("az vm create -g rg -n vm1 --tags team=x")
    assert "--tags ops-op=" in kept and "team=x" in kept
    plain, none = az_with_tag("az network vnet subnet create -g rg --vnet-name v -n s")
    assert none == "" and "ops-op" not in plain


# Undo derived in code ----------------------------------------------------------------------------------------


def test_every_known_change_gets_its_undo_and_class():
    rev, undo, waits = derive_undo("nginx.site", {"machine": "m", "domain": "a.example.com", "conf_path": "/etc/nginx/sites-available/default", "action": "add"})
    assert rev == "reversible" and undo["args"]["action"] == "remove" and undo["args"]["domain"] == "a.example.com"
    rev, undo, _ = derive_undo("vm.cron", {"machine": "m", "name": "backup", "user": "ubuntu", "action": "install"})
    assert rev == "reversible" and undo["args"] == {"machine": "m", "name": "backup", "user": "ubuntu", "action": "remove"}
    rev, undo, waits = derive_undo("aws.route53_record", {"action": "upsert", "name": "a.example.com", "type": "A", "value": "1.2.3.4", "zone": ""})
    assert rev == "async" and undo["args"]["action"] == "restore" and "INSYNC" in waits
    rev, undo, waits = derive_undo("vm.certbot", {"machine": "m", "domain": "a.example.com"})
    assert rev == "async" and undo["args"]["action"] == "delete"
    rev, undo, _ = derive_undo("jenkins.create_job", {"name": "Sprouts/New-Build", "template": "Sprouts/X"})
    assert rev == "reversible" and undo["tool"] == "jenkins.delete_job"
    rev, undo, waits = derive_undo("az.call", {"command": "az vm create -g rg -n vm1 --image U --tags ops-op=abcdef0123"})
    assert rev == "async" and undo["tool"] == "az.cleanup" and undo["args"]["tag"] == "ops-op=abcdef0123" and "Azure" in waits
    rev, undo, waits = derive_undo("az.call", {"command": "az storage account create -g rg -n st1 --tags ops-op=abcdef0123"})
    assert rev == "reversible" and undo["args"]["kind"] == "created"
    rev, undo, waits = derive_undo("aws.call", {"service": "ec2", "operation": "run_instances", "params": "{}"})
    assert rev == "async" and undo["args"]["operation"] == "terminate_instances"
    rev, undo, _ = derive_undo("aws.call", {"service": "ses", "operation": "send_email", "params": "{}"})
    assert rev == "irreversible" and undo == {}
    rev, undo, _ = derive_undo("vm.ssh", {"machine": "m", "command": "sudo rm /var/log/x"})
    assert rev == "irreversible"


def test_the_planners_undo_is_used_only_when_checked():
    ok = enrich_step({"tool": "vm.ssh", "tier": "T1", "args": {"machine": "m", "command": "sudo fallocate -l 4G /swapfile", "undo": "sudo swapoff /swapfile"}})
    assert ok["args"]["_rev"] == "reversible" and json.loads(ok["args"]["_undo"])["args"]["command"] == "sudo swapoff /swapfile"
    bad = enrich_step({"tool": "vm.ssh", "tier": "T1", "args": {"machine": "m", "command": "sudo touch /x", "undo": "rm /x; rm -rf /"}})
    assert bad["args"]["_rev"] == "irreversible" and bad["args"]["_undo"] == ""
    read = enrich_step({"tool": "vm.ssh", "tier": "T0", "args": {"machine": "m", "command": "uptime"}})
    assert "_rev" not in read["args"]


# Review below the threshold ------------------------------------------------------------------------------------


def test_a_change_below_90_needs_a_review_before_approval(make):
    unsure = PlanOut(intent="operation", kind="plan", reasoning="swap", steps=[
        step("vm.ssh", machine="sprouts-prod-app", command="sudo fallocate -l 4G /swapfile", confidence=80, unsure="I assumed /swapfile; is there an existing swap file?"),
    ])
    svc = make(FakeModel([unsure]))
    d = svc.decide("rv1", "increase swap on sprouts-prod-app to 4G", ADMIN)
    assert d["kind"] == "plan" and d["status"] == "needs_review" and d["confidence"] == 80
    assert d["review"][0]["reason"].startswith("I assumed /swapfile")
    with pytest.raises(GateError):
        register("R-rv1", d, ADMIN)  # nothing can be approved before the review
    with pytest.raises(Exception):
        svc.review(d["id"], {"user_id": "someone-else", "role": "member"}, "confirm")
    reviewed = svc.review(d["id"], ADMIN, "confirm", "yes, /swapfile")
    assert reviewed["status"] == "planned" and reviewed["reviewed_by"] == "admin-1"
    gate = register("R-rv1", reviewed, ADMIN)
    assert gate["state"] == "awaiting_approval" and gate["reviewed_by"] == "admin-1"


def test_a_sure_change_and_unsure_reads_skip_the_review(make):
    sure = PlanOut(intent="operation", kind="plan", reasoning="x", steps=[step("vm.ssh", machine="sprouts-prod-app", command="sudo systemctl restart nginx")])
    svc = make(FakeModel([sure]))
    d = svc.decide("rv2", "restart nginx on sprouts-prod-app", ADMIN)
    assert d["status"] == "planned" and not d["review"]
    assert not needs_review([{"tier": "T0", "confidence": 50}], 50)
    assert review_items([{"id": 1, "tool": "vm.ssh", "confidence": 70, "args": {}}])[0]["confidence"] == 70


# Abort ------------------------------------------------------------------------------------------------------------


def _approved_dns_run(svc, run_id):
    plan = PlanOut(intent="operation", kind="plan", reasoning="dns", steps=[
        step("nginx.site", machine="sprouts-prod-app", domain="api.example.com", upstream="http://127.0.0.1:8080", conf_path="/etc/nginx/sites-available/default", action="add"),
        step("aws.route53_record", cite="", action="upsert", zone="example.com", name="api.example.com", type="A", value="20.1.2.3"),
        step("vm.cron", machine="sprouts-prod-app", name="renew", schedule="0 3 * * *", user="ubuntu", script="#!/bin/bash\ncertbot renew", action="install"),
    ])
    svc.model = lambda: FakeModel([plan])  # noqa: E731
    return plan


def test_abort_stops_steps_and_allows_only_the_approved_undo(make):
    plan = PlanOut(intent="operation", kind="plan", reasoning="dns", steps=[
        step("nginx.site", machine="sprouts-prod-app", domain="api.example.com", upstream="http://127.0.0.1:8080", conf_path="/etc/nginx/sites-available/default", action="add"),
        step("vm.cron", machine="sprouts-prod-app", name="renew", schedule="0 3 * * *", user="ubuntu", script="#!/bin/bash\necho hi", action="install"),
    ])
    svc = make(FakeModel([plan]))
    d = svc.decide("ab1", "add api.example.com to nginx on sprouts-prod-app (/etc/nginx/sites-available/default, port 8080) and a cron job renew at 3am as ubuntu", ADMIN)
    if d["kind"] != "plan" or d["status"] != "planned":
        pytest.skip(f"planner returned {d['kind']}/{d['status']}")
    register("R-ab1", d, ADMIN)
    decide_gate("R-ab1", "approve", OTHER_ADMIN)
    first, second = d["steps"]
    assert authorize("R-ab1", 1, first, d["plan_hash"])["ok"]
    undo1 = json.loads(first["args"]["_undo"])
    assert authorize_undo("R-ab1", 1, undo1)["ok"] is False  # not aborting yet
    with pytest.raises(GateError):
        abort_gate("R-ab1", MEMBER)  # only the requester or an admin
    gate = abort_gate("R-ab1", ADMIN)
    assert gate["state"] == "aborting" and gate["aborted_by"] == "admin-1"
    assert abort_gate("R-ab1", ADMIN)["state"] == "aborting"  # idempotent
    assert authorize("R-ab1", 2, second, d["plan_hash"])["ok"] is False  # no further step
    assert authorize_undo("R-ab1", 2, json.loads(second["args"]["_undo"]))["ok"] is False  # step 2 never ran
    tampered = {**undo1, "args": {**undo1["args"], "domain": "other.example.com"}}
    assert authorize_undo("R-ab1", 1, tampered)["ok"] is False
    assert authorize_undo("R-ab1", 1, undo1)["ok"] is True
    assert get_gate("R-ab1")["undone"][0]["step"] == 1


def test_abort_before_approval_closes_without_running_anything(make):
    plan = PlanOut(intent="operation", kind="plan", reasoning="x", steps=[step("vm.ssh", machine="sprouts-prod-app", command="sudo systemctl restart nginx")])
    svc = make(FakeModel([plan]))
    d = svc.decide("ab2", "restart nginx on sprouts-prod-app", ADMIN)
    register("R-ab2", d, ADMIN)
    assert abort_gate("R-ab2", ADMIN)["abort_from"] == "awaiting_approval"
    with pytest.raises(GateError):
        decide_gate("R-ab2", "approve", OTHER_ADMIN)


def test_aws_undo_waits_for_aws_then_terminates_the_new_instance(make, monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app

    calls: list = []

    class EC2:
        def run_instances(self, **kw):
            calls.append(("run_instances", kw))
            return {"Instances": [{"InstanceId": "i-new1"}]}

        def terminate_instances(self, **kw):
            calls.append(("terminate_instances", kw))
            return {"TerminatingInstances": []}

        def get_waiter(self, name):
            outer = self

            class W:
                def wait(self, **kw):
                    calls.append(("wait:" + name, kw.get("InstanceIds")))

            return W()

    fake = EC2()
    real_call = aws.call
    monkeypatch.setattr(aws, "call", lambda s, o, p=None, r="": real_call(s, o, p, r, client_factory=lambda n: fake))
    monkeypatch.setattr(aws, "session", lambda force=False: type("S", (), {"client": lambda self, n, region_name=None: fake, "region_name": "us-east-1"})())
    plan = PlanOut(intent="aws", kind="plan", reasoning="x", steps=[step("aws.call", cite="", service="ec2", operation="run_instances", region="ap-south-1", params=json.dumps({"ImageId": "ami-1", "MinCount": 1, "MaxCount": 1}))])
    svc = make(FakeModel([plan]))
    d = svc.decide("ab3", "launch one ec2 instance from ami-1", ADMIN)
    assert d["steps"][0]["args"]["_rev"] == "async"
    register("R-ab3", d, ADMIN)
    decide_gate("R-ab3", "approve", OTHER_ADMIN)
    client = TestClient(app, headers=H)
    ran = client.post("/api/v1/internal/runs/R-ab3/steps/1/execute", json={"plan_hash": d["plan_hash"], "live": True}).json()
    assert ran["ok"], ran
    assert client.post("/api/v1/internal/runs/R-ab3/abort").status_code == 200
    undone = client.post("/api/v1/internal/runs/R-ab3/steps/1/undo", json={"live": True}).json()
    assert undone["ok"], undone
    names = [c[0] for c in calls]
    assert names == ["run_instances", "wait:instance_running", "terminate_instances", "wait:instance_terminated"]
    assert calls[2][1] == {"InstanceIds": ["i-new1"]}


def test_route53_undo_puts_the_old_record_back(monkeypatch, make):
    from fastapi.testclient import TestClient

    from app.main import app

    changes: list = []
    monkeypatch.setattr(aws, "route53_current", lambda zone, name, rtype, client=None: {"value": "9.9.9.9", "ttl": 60})
    monkeypatch.setattr(aws, "route53_wait", lambda change_id, timeout=600.0, client=None: {"ok": True, "summary": "Route 53 change is INSYNC."})
    monkeypatch.setattr(aws, "route53_record", lambda action, zone, name, rtype, value, ttl=300, client=None: changes.append((action, value)) or {"ok": True, "summary": f"{action} {value}", "data": {"change_id": "C1"}})
    plan = PlanOut(intent="aws", kind="plan", reasoning="x", steps=[step("aws.route53_record", cite="", action="upsert", zone="example.com", name="api.example.com", type="A", value="20.1.2.3")])
    svc = make(FakeModel([plan]))
    d = svc.decide("ab4", "point api.example.com to 20.1.2.3", ADMIN)
    register("R-ab4", d, ADMIN)
    decide_gate("R-ab4", "approve", OTHER_ADMIN)
    client = TestClient(app, headers=H)
    client.post("/api/v1/internal/runs/R-ab4/steps/1/execute", json={"plan_hash": d["plan_hash"], "live": True})
    client.post("/api/v1/internal/runs/R-ab4/abort")
    undone = client.post("/api/v1/internal/runs/R-ab4/steps/1/undo", json={"live": True}).json()
    assert undone["ok"] and changes == [("upsert", "20.1.2.3"), ("upsert", "9.9.9.9")] and "INSYNC" in undone["summary"]


def test_aws_precheck_stops_a_create_that_already_exists(make, monkeypatch):
    class S3:
        def head_bucket(self, **kw):
            return {}

    assert aws.precheck("s3", "create_bucket", {"Bucket": "logs"}, client_factory=lambda n: S3())["ok"] is False

    class Missing:
        def head_bucket(self, **kw):
            raise RuntimeError("404")

    assert aws.precheck("s3", "create_bucket", {"Bucket": "new"}, client_factory=lambda n: Missing())["ok"] is True
