"""The security audit: telling an order for one, fixing a finding only after an approval, and the AWS and Google checks."""

import datetime as dt
import json
from pathlib import Path

import pytest

from app.connectors import aws_audit, gcp_audit
from app.decide import audit, gates
from app.decide.ops import derive_undo
from app.decide.planner import ssh_tier, tier_of
from app.decide.store import MemoryDocStore
from tests.test_claude_first import _reply
from tests.test_claude_planner import ADMIN, FakeModel, _plan, make  # noqa: F401  (fixture)

# Written by engine/tests/security-audit.mjs from its stand-in clouds and server.
FINDINGS = json.loads((Path(__file__).parent / "fixtures" / "audit_findings.json").read_text())


def finding(rule, target=""):
    return next(f for f in FINDINGS if f["rule"] == rule and (not target or f["target"] == target))


def saved(store, chat="chat-1"):
    store.put(audit.AUDITS, "audit-R-1", {"chat_id": chat, "scope": "all", "findings_json": json.dumps(FINDINGS), "created_at": "2026-12-30T06:00:00Z"})
    return store


@pytest.mark.parametrize("text,scope,target", [
    ("Run a full security audit of all my cloud accounts, servers, DNS and monitoring", "all", ""),
    ("run the detailed diagnostic on each and every infra and find out the loopholes and data leaks", "all", ""),
    ("audit my azure account", "azure", ""),
    ("do a security audit of sprouts-test-app", "servers", "sprouts-test-app"),
    ("check the nginx servers for loopholes", "servers", ""),
    ("security scan of the dns of example.com", "dns", ""),
    ("have we been hacked?", "all", ""),
    ("what is open to the internet?", "all", ""),
    ("run an audit", "all", ""),
])
def test_an_audit_order(text, scope, target):
    assert audit.is_audit_order(text)
    args = audit.audit_args(text, ["sprouts-test-app", "sprouts-test-db"])
    assert (args["scope"], args.get("target", "")) == (scope, target)


@pytest.mark.parametrize("text", [
    "show the audit log", "how do I run a security audit?", "give me a detailed cost analysis for November", "why is sptsbackend slow?",
    "deploy sptsbackend to staging", "is nginx open on sprouts-test-app", "explain the security audit", "diagnose nginx on sprouts-test-app",
    "show errors for sproutsbackend", "what did the last audit find?", "npm audit in the ui repo", "open the internet explorer page",
])
def test_not_an_audit_order(text):
    assert not audit.is_audit_order(text)


@pytest.mark.parametrize("text,wanted", [
    ("Fix finding A-1b2c3d", {"ids": ["A-1B2C3D"]}),
    ("please fix A-1B2C3D and A-000001", {"ids": ["A-1B2C3D", "A-000001"]}),
    ("fix finding 3", {"number": 3, "sure": True}),
    ("fix all critical findings", {"level": "critical", "sure": True}),
    ("fix all the loopholes", {"all": True, "sure": True}),
    ("fix nginx on sprouts-test-app", None), ("fix the backend", None), ("how do I fix finding 3?", None), ("fix everything on the staging backend", None),
])
def test_which_finding(text, wanted):
    assert audit.fix_target(text) == wanted


def test_every_ready_step_is_one_the_agent_may_run():
    for f in FINDINGS:
        for step in [*(f.get("fix") or []), *((f.get("keepSome") or {}).get("steps") or [])]:
            filled = audit._filled(step, ["203.0.113.4/32", "198.51.100.0/24"])
            assert audit._tier(filled) in {"T0", "T1", "T2"}, (f["rule"], filled)
            assert audit.ALLOW not in json.dumps(filled)


def test_an_open_port_asks_who_may_stay_and_then_plans():
    store = saved(MemoryDocStore())
    f = finding("open-data", "qdrant-node1")
    asked = audit.plan_fix(f"fix finding {f['id']}", "chat-1", store, True)
    assert asked.kind == "reply" and "27017" in asked.reply and "Nothing was changed" in asked.reply
    assert "203.0.113.9" in asked.ask["suggestions"][1]
    kept = audit.plan_fix(f"fix finding {f['id']}\n\n{audit.MORE} 203.0.113.9 and 198.51.100.0/24", "chat-1", store, True)
    assert [s["tool"] for s in kept.steps] == ["az.call", "az.call", "security.audit"]
    assert "--source-address-prefixes 203.0.113.9/32 198.51.100.0/24 " in kept.steps[0]["args"]["command"]
    assert kept.steps[-1]["args"]["only"] == f["id"]
    closed = audit.plan_fix(f"fix finding {f['id']}\n\n{audit.MORE} Nobody, close it completely", "chat-1", store, True)
    assert [s["tool"] for s in closed.steps] == ["az.call", "security.audit"]
    assert closed.constraints["must_approve"] is True
    wide = audit.plan_fix(f"fix finding {f['id']}\n\n{audit.MORE} 0.0.0.0/0", "chat-1", store, True)
    assert wide.kind == "reply" and "too wide" in wide.reply


def test_an_aws_fix_repeats_the_rule_for_each_address():
    store = saved(MemoryDocStore())
    f = finding("open-sign-in", "web-1")
    plan = audit.plan_fix(f"fix finding {f['id']} but allow 203.0.113.9 and 198.51.100.7", "chat-1", store, True)
    first = json.loads(plan.steps[0]["args"]["params"])
    assert first["IpPermissions"][0]["IpRanges"] == [{"CidrIp": "203.0.113.9/32"}, {"CidrIp": "198.51.100.7/32"}]
    assert plan.steps[1]["args"]["operation"] == "revoke_security_group_ingress"


def test_a_finding_without_steps_is_planned_by_claude_or_explained():
    store = saved(MemoryDocStore())
    f = next(x for x in FINDINGS if not x.get("fix") and x["source"] == "server" and x["area"] != "Attack signs" and x["severity"] != "info")
    assert f["title"] in audit.plan_fix(f"fix finding {f['id']}", "chat-1", store, True)
    said = audit.plan_fix(f"fix finding {f['id']}", "chat-1", store, False)
    assert said.kind == "reply" and f["solution"][0] in said.reply
    assert audit.plan_fix("fix finding A-FFFFFF", "chat-1", store, True).kind == "reply"
    assert audit.plan_fix("fix issue 214", "other-chat", store, True) is None  # not an audit chat: a GitHub issue


def test_undo_of_a_firewall_rule_removes_the_rule():
    rev, undo, _ = derive_undo("az.call", {"command": "az network nsg rule create -g rg --nsg-name n1 -n audit-deny-22 --priority 200 --access Deny --subscription s2"})
    assert rev == "reversible" and undo == {"tool": "az.call", "args": {"command": "az network nsg rule delete -g rg --nsg-name n1 -n audit-deny-22 --subscription s2"}}


def test_an_audit_starts_without_the_model_and_a_fix_always_waits(make, monkeypatch):
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    model = FakeModel([_reply()])
    service = make(model)
    decision = service.decide("chat-9", "Run a full security audit", ADMIN)
    assert (decision["kind"], decision["intent"], decision["status"]) == ("plan", "security", "planned")
    assert [s["tool"] for s in decision["steps"]] == ["security.audit"] and not decision["needs_approval"]
    saved(service.store, "chat-9")
    f = finding("open-data", "qdrant-node1")
    asked = service.decide("chat-9", f"Fix finding {f['id']}", ADMIN)
    assert asked["kind"] == "reply" and asked["status"] == "awaiting_input"
    plan = service.decide("chat-9", "Nobody, close it completely", ADMIN)
    assert plan["kind"] == "plan" and plan["needs_approval"], plan["reply"]
    assert plan["steps"][0]["args"]["_rev"] == "reversible" and "rule delete" in plan["steps"][0]["args"]["_undo"]
    gate = gates.register("R-77", plan, ADMIN, service.store)
    assert gate["state"] == "awaiting_approval"
    first = plan["steps"][0]
    assert not gates.authorize("R-77", 1, first, plan["plan_hash"], service.store)["ok"]
    # A new order while the question is open is not read as its answer.
    service.decide("chat-9", f"Fix finding {f['id']}", ADMIN)
    assert service.decide("chat-9", "Run a full security audit of azure", ADMIN)["intent"] == "security"
    assert not model.calls


# AWS ---------------------------------------------------------------------------------------------------------


class Denied(Exception):
    response = {"Error": {"Code": "AccessDenied"}}


class Missing(Exception):
    def __init__(self, code):
        self.response = {"Error": {"Code": code}}


class FakeAws:
    def __init__(self, service, answers, seen):
        self.service, self.answers, self.seen = service, answers, seen

    def can_paginate(self, _):
        return False

    def __getattr__(self, operation):
        def call(**params):
            self.seen.append((self.service, operation, params))
            got = self.answers.get(f"{self.service}.{operation}", {})
            got = got(params) if callable(got) else got
            if isinstance(got, Exception):
                raise got
            return got

        return call


def test_the_aws_checks():
    old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=400)
    everyone = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    answers = {
        "ec2.describe_regions": {"Regions": [{"RegionName": "ap-south-1"}]},
        "ec2.describe_instances": {"Reservations": [{"Instances": [{"InstanceId": "i-1", "PublicIpAddress": "3.3.3.3", "State": {"Name": "running"}, "SecurityGroups": [{"GroupId": "sg-1"}], "Tags": [{"Key": "Name", "Value": "web-1"}], "MetadataOptions": {"HttpTokens": "optional", "HttpEndpoint": "enabled"}}]}]},
        "ec2.describe_security_groups": {"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "web", "IpPermissions": [everyone, {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}]},
        "ec2.describe_addresses": {"Addresses": [{"PublicIp": "4.4.4.4", "AllocationId": "eip-1"}]},
        "ec2.describe_snapshots": {"Snapshots": [{"SnapshotId": "snap-1", "VolumeSize": 8}]},
        "rds.describe_db_instances": {"DBInstances": [{"DBInstanceIdentifier": "db1", "PubliclyAccessible": True, "StorageEncrypted": True, "BackupRetentionPeriod": 0, "Engine": "postgres"}]},
        "s3.list_buckets": {"Buckets": [{"Name": "open-one"}, {"Name": "closed-one"}]},
        "s3.get_public_access_block": lambda p: Missing("NoSuchPublicAccessBlockConfiguration") if p["Bucket"] == "open-one" else {"PublicAccessBlockConfiguration": aws_audit._BLOCK},
        "s3control.get_public_access_block": Missing("NoSuchPublicAccessBlockConfiguration"),
        "sts.get_caller_identity": {"Account": "1"},
        "s3.get_bucket_policy_status": {"PolicyStatus": {"IsPublic": True}},
        "iam.get_account_summary": {"SummaryMap": {"AccountAccessKeysPresent": 1, "AccountMFAEnabled": 0}},
        "iam.list_users": {"Users": [{"UserName": "ci"}]},
        "iam.get_login_profile": Missing("NoSuchEntity"),
        "iam.list_access_keys": {"AccessKeyMetadata": [{"AccessKeyId": "AKIAEXAMPLE1234", "Status": "Active", "CreateDate": old}]},
        "guardduty.list_detectors": Denied(),
        "cloudtrail.describe_trails": {"trailList": []},
        "route53.list_hosted_zones": {"HostedZones": [{"Id": "/hostedzone/Z1", "Name": "example.com."}]},
        "route53.list_resource_record_sets": {"ResourceRecordSets": [{"Name": "a.example.com.", "Type": "A", "ResourceRecords": [{"Value": "4.4.4.4"}]}]},
    }
    seen = []
    body = aws_audit.Audit(lambda service, region: FakeAws(service, answers, seen)).run()
    rules = {f["rule"].split(":")[0] for f in body["findings"]}
    assert {"unused-ip", "imds-v1", "public-snapshot", "rds-public", "rds-no-backup", "public-bucket", "root-key", "root-mfa", "old-key", "no-cloudtrail"} <= rules
    assert [f["target"] for f in body["findings"] if f["rule"] == "public-bucket"] == ["open-one"]
    assert body["exposures"][0]["machine"] == "web-1" and [r["from"] for r in body["exposures"][0]["rules"]] == [22]
    assert set(body["ips"]) == {"4.4.4.4"} and body["zones"][0]["records"][0]["name"] == "a.example.com"
    assert any("guardduty" in line for line in body["missing"])
    assert "AKIAEXAMPLE1234"[-4:] in json.dumps(body)
    from app.connectors.aws import tier

    assert {tier(s, o, p)[0] for s, o, p in seen} == {"T0"}
    for f in body["findings"]:
        assert f["solution"] and f["risk"]
        for step in f.get("fix") or []:
            assert tier_of(step["tool"], step["args"]) in {"T1", "T2"}, step


# Google Cloud --------------------------------------------------------------------------------------------------


def test_the_google_checks_read_the_firewall_in_order():
    net = "https://www.googleapis.com/compute/v1/projects/p1/global/networks/default"
    pages = {
        "/global/firewalls": {"items": [
            {"name": "all", "network": net, "direction": "INGRESS", "priority": 1000, "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["20-30", "443"]}]},
            {"name": "no-ssh", "network": net, "direction": "INGRESS", "priority": 900, "sourceRanges": ["0.0.0.0/0"], "denied": [{"IPProtocol": "tcp", "ports": ["22"]}]},
            {"name": "tagged", "network": net, "direction": "INGRESS", "priority": 900, "sourceRanges": ["0.0.0.0/0"], "targetTags": ["db"], "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}]},
        ]},
        "/aggregated/instances": {"items": {"zones/a": {"instances": [{"name": "vm1", "networkInterfaces": [{"network": net, "accessConfigs": [{"natIP": "34.1.1.1"}]}]}]}, "zones/b": {}}},
        "/aggregated/addresses": {"items": {}},
        "/v1/b": {"items": [{"name": "files"}]},
        "/iam": {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]},
        "/instances": {"items": [{"name": "sql1", "settings": {"ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": [{"value": "0.0.0.0/0"}]}, "backupConfiguration": {"enabled": True}}}]},
        "/managedZones": {"error": "SERVICE_DISABLED"},
    }

    def get(url, params):
        key = next((k for k in sorted(pages, key=len, reverse=True) if url.endswith(k)), None)
        if key is None:
            return 200, {}
        return (403 if "error" in pages[key] else 200), pages[key]

    body = gcp_audit.Audit(get, lambda url, data: (200, {"bindings": [{"role": "roles/editor", "members": ["serviceAccount:a@p1"]}]})).run(["p1"])
    assert body["exposures"][0]["open"] == [[20, 21], [23, 30], [443, 443]]
    assert {"public-bucket", "db-everyone", "app-full-rights:roles/editor"} <= {f["rule"] for f in body["findings"]}
    assert body["missing"] == [] and not any(f.get("fix") for f in body["findings"])


@pytest.mark.parametrize("text, scope", [
    ("Run a full diagnostic on my entire infra", "all"),
    ("run the detailed diagnostic on each and every cloud account", "all"),
    ("find out the loopholes, data leaks, issues and hacker attacks", "all"),
    ("is my infra secure?", "all"),
    ("check if anyone is attacking my servers", "servers"),
    ("which public ips are exposed", "all"),
    ("can someone ddos my servers", "servers"),
    ("audit the coverage of my whole infra for network loopholes", "all"),
])
def test_everyday_queries_start_the_audit(text, scope):
    assert audit.is_audit_order(text)
    assert audit.audit_args(text, [])["scope"] == scope


@pytest.mark.parametrize("text", [
    "check the health of my vm", "why is the backend down", "run a cost audit", "deploy the backend to staging",
    "diagnose why nginx is failing on vm1", "show the audit log", "is the backend server up", "which ports does nginx use", "why does the api get no traffic",
])
def test_other_queries_do_not(text):
    assert not audit.is_audit_order(text)


# Every check of the two clouds is proven with a planted problem --------------------------------------------------

EVERYBODY = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*"}]})
FIRED: set[str] = set()


def test_every_other_aws_check_finds_its_planted_problem():
    old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=400)
    udp = {"IpProtocol": "udp", "FromPort": 53, "ToPort": 53, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    group = {"GroupId": "sg-1", "GroupName": "default", "IpPermissions": [udp], "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}
    answers = {
        "ec2.describe_regions": {"Regions": [{"RegionName": "ap-south-1"}]},
        "ec2.describe_instances": {"Reservations": [{"Instances": [{"InstanceId": "i-1", "VpcId": "vpc-1", "PublicIpAddress": "3.3.3.3", "State": {"Name": "running"}, "SecurityGroups": [{"GroupId": "sg-1"}]}]}]},
        "ec2.describe_security_groups": {"SecurityGroups": [group]},
        "ec2.describe_vpcs": {"Vpcs": [{"VpcId": "vpc-1"}]},
        "ec2.describe_volumes": {"Volumes": [{"VolumeId": "vol-1", "Encrypted": False}]},
        "ec2.describe_images": {"Images": [{"ImageId": "ami-1", "Public": True}]},
        "rds.describe_db_instances": {"DBInstances": [{"DBInstanceIdentifier": "db1", "StorageEncrypted": False, "BackupRetentionPeriod": 7}]},
        "rds.describe_db_snapshots": {"DBSnapshots": [{"DBSnapshotIdentifier": "s1", "DBInstanceIdentifier": "db1"}]},
        "elbv2.describe_load_balancers": {"LoadBalancers": [{"LoadBalancerName": "lb", "LoadBalancerArn": "a", "Type": "application", "Scheme": "internet-facing"}]},
        "elbv2.describe_listeners": {"Listeners": [{"Protocol": "HTTP", "Port": 80, "ListenerArn": "l", "DefaultActions": [{"Type": "forward"}]}]},
        "lambda.list_functions": {"Functions": [{"FunctionName": "f"}]},
        "lambda.get_function_url_config": {"AuthType": "NONE"},
        "lambda.get_policy": {"Policy": EVERYBODY},
        "eks.list_clusters": {"clusters": ["k"]},
        "eks.describe_cluster": {"cluster": {"resourcesVpcConfig": {"endpointPublicAccess": True, "publicAccessCidrs": ["0.0.0.0/0"]}}},
        "ecr.describe_repositories": {"repositories": [{"repositoryName": "api"}]},
        "ecr.get_repository_policy": {"policyText": EVERYBODY},
        "elasticache.describe_replication_groups": {"ReplicationGroups": [{"ReplicationGroupId": "c"}]},
        "opensearch.list_domain_names": {"DomainNames": [{"DomainName": "s"}]},
        "opensearch.describe_domain": {"DomainStatus": {"AccessPolicies": EVERYBODY}},
        "dynamodb.list_tables": {"TableNames": ["t"]},
        "dynamodb.describe_continuous_backups": {"ContinuousBackupsDescription": {"PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "DISABLED"}}},
        "sqs.list_queues": {"QueueUrls": ["https://sqs/1/q"]},
        "sqs.get_queue_attributes": {"Attributes": {"Policy": EVERYBODY}},
        "sns.list_topics": {"Topics": []},
        "secretsmanager.list_secrets": {"SecretList": [{"Name": "db", "CreatedDate": old}]},
        "redshift.describe_clusters": {"Clusters": [{"ClusterIdentifier": "w", "PubliclyAccessible": True}]},
        "efs.describe_file_systems": {"FileSystems": [{"FileSystemId": "fs-1", "Encrypted": False}]},
        "resourcegroupstaggingapi.get_resources": {"ResourceTagMappingList": [{"ResourceARN": "arn:aws:ec2:r:1:i"}, {"ResourceARN": "arn:aws:sagemaker:r:1:n"}]},
        "s3.list_buckets": {"Buckets": [{"Name": "b"}]},
        "s3.get_public_access_block": Missing("NoSuchPublicAccessBlockConfiguration"),
        "s3control.get_public_access_block": Missing("NoSuchPublicAccessBlockConfiguration"),
        "sts.get_caller_identity": {"Account": "111111111111"},
        "iam.get_account_summary": {"SummaryMap": {"AccountMFAEnabled": 1}},
        "iam.get_account_password_policy": Missing("NoSuchEntity"),
        "iam.list_users": {"Users": [{"UserName": "ann"}]},
        "iam.get_login_profile": {"LoginProfile": {}},
        "iam.list_roles": {"Roles": [{"RoleName": "any", "AssumeRolePolicyDocument": json.loads(EVERYBODY)}, {"RoleName": "far", "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222222222222:root"}}]}}]},
        "iam.list_entities_for_policy": {"PolicyUsers": [{"UserName": x} for x in "abcd"]},
        "iam.list_policies": {"Policies": [{"Arn": "p", "PolicyName": "all", "DefaultVersionId": "v1"}]},
        "iam.get_policy_version": {"PolicyVersion": {"Document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}},
        "guardduty.list_detectors": lambda p: {"DetectorIds": []},
        "cloudfront.list_distributions": {"DistributionList": {"Items": [{"Id": "E1", "DefaultCacheBehavior": {"ViewerProtocolPolicy": "allow-all"}}]}},
        "wafv2.list_web_acls": {"WebACLs": []},
    }
    seen = []
    body = aws_audit.Audit(lambda service, region: FakeAws(service, answers, seen)).run()
    # The attack findings of GuardDuty need a detector, which is the opposite of the planted "nobody watches".
    answers["guardduty.list_detectors"] = {"DetectorIds": ["d"]}
    answers["guardduty.list_findings"] = {"FindingIds": ["1"]}
    answers["guardduty.get_findings"] = {"Findings": [{"Type": "X", "Title": "Miner", "Severity": 8}]}
    more = aws_audit.Audit(lambda service, region: FakeAws(service, answers, seen)).run()
    found = body["findings"] + more["findings"]
    FIRED.update(f["rule"].split(":")[0] for f in found)
    assert all(f["solution"] and f["risk"] and f["evidence"] for f in found)
    assert body["exposures"][0]["udp"] == [[53, 53]] and body["exposures"][0]["rules"] == []
    from app.connectors.aws import tier

    assert {tier(s, o, p)[0] for s, o, p in seen} == {"T0"}, sorted({(s, o) for s, o, p in seen if tier(s, o, p)[0] != "T0"})
    rows = {r["part"]: r for r in body["coverage"]}
    assert "sagemaker (1)" in rows["Other AWS services with tagged resources"]["note"]
    json.dumps(body)


def test_a_refused_aws_read_shows_in_the_coverage():
    body = aws_audit.Audit(lambda service, region: FakeAws(service, {"ec2.describe_regions": {"Regions": [{"RegionName": "r"}]}, "rds.describe_db_instances": Denied(), "s3.list_buckets": Denied()}, [])).run()
    rows = {r["part"].split(":")[0]: r["state"] for r in body["coverage"]}
    assert rows["Databases"] == "not checked" and rows["S3 buckets"] == "not checked" and rows["Load balancers"] == "checked"


def test_every_other_google_check_finds_its_planted_problem():
    old = "2020-01-01T00:00:00Z"
    pages = {
        "/aggregated/instances": {"items": {"z": {"instances": [{"name": "vm1", "serviceAccounts": [{"email": "1-compute@developer.gserviceaccount.com", "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}]}]}}},
        "/aggregated/addresses": {"items": {"z": {"addresses": [{"name": "a", "address": "34.1.1.9", "status": "RESERVED"}]}}},
        "/aggregated/subnetworks": {"items": {"z": {"subnetworks": [{"name": "s"}]}}},
        "/v1/b": {"items": [{"name": "files"}]},
        "/v1/projects/p1/instances": {"items": [{"name": "sql1", "settings": {"ipConfiguration": {"ipv4Enabled": True}}}]},
        "/serviceAccounts": {"accounts": [{"name": "projects/p1/serviceAccounts/x", "email": "x@p1"}]},
        "/keys": {"keys": [{"validAfterTime": old}]},
        "/locations/-/services": {"services": [{"name": "projects/p1/locations/r/services/web"}]},
        ":getIamPolicy": {"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]},
        "/clusters": {"clusters": [{"name": "k"}]},
        "/datasets": {"datasets": [{"datasetReference": {"datasetId": "d"}}]},
        "/datasets/d": {"access": [{"specialGroup": "allAuthenticatedUsers"}]},
    }

    def get(url, params):
        key = next((k for k in sorted(pages, key=len, reverse=True) if url.endswith(k)), None)
        return 200, pages.get(key, {})

    body = gcp_audit.Audit(get, lambda url, data: (200, {"bindings": [{"role": "roles/viewer", "members": ["allUsers"]}]})).run(["p1"])
    FIRED.update("gcp " + f["rule"].split(":")[0] for f in body["findings"])
    assert {r["state"] for r in body["coverage"]} == {"checked"} and body["missing"] == []
    json.dumps(body)


def test_no_cloud_check_is_unproven():
    import re

    root = Path(aws_audit.__file__).parent
    first = {"unused-ip", "imds-v1", "public-snapshot", "rds-public", "rds-no-backup", "public-bucket", "root-key", "root-mfa", "old-key", "no-cloudtrail"}  # test_the_aws_checks
    google = {"public-bucket", "db-everyone", "app-full-rights"}  # test_the_google_checks_read_the_firewall_in_order
    rules = lambda *files: {m.split(":")[0] for f in files for m in re.findall(r'rule=f?"([a-z0-9-]+)', (root / f).read_text())}  # noqa: E731
    aws = rules("aws_audit.py", "aws_audit_more.py")
    gcp = rules("gcp_audit.py")
    assert aws - first - FIRED == set()
    assert {f"gcp {r}" for r in gcp - google} - FIRED == set()
    assert aws and gcp


def test_a_change_that_follows_an_audit_waits_however_it_is_asked(make, monkeypatch):
    """"Fix them" names no finding, so another planner writes the change. The setting for an admin's own changes must not run it."""
    monkeypatch.setenv("DECIDE_ADMIN_WRITES_NEED_APPROVAL", "off")
    from app.decide.slots import SlotModel

    class Model:
        """Reads nothing out of the words, and plans a change for whatever it is asked."""

        def with_structured_output(self, schema):
            answer = SlotModel(intent="other") if schema is SlotModel else _plan(command="sudo systemctl restart nginx")
            return type("Runner", (), {"invoke": lambda self, *a, **k: answer})()

    # Without an audit, the setting does what the owner chose: an admin's own change runs at once.
    plain = make(Model()).decide("chat-0", "ssh to dgx-1 and run sudo systemctl restart nginx", ADMIN)
    assert plain["kind"] == "plan" and not plain["needs_approval"]
    kinds = set()
    for n, text in enumerate(["fix them", "yes, do the first one", "fix everything you found", "make it private and secure"]):
        service = make(Model())
        saved(service.store, f"chat-a{n}")
        d = service.decide(f"chat-a{n}", text, ADMIN)
        assert d["constraints"].get("must_approve") is True, text
        kinds.add(d["kind"])
        assert d["kind"] in {"remediate", "delegate"} or (d["kind"] == "plan" and d["needs_approval"]), (text, d["kind"])
    assert "plan" in kinds
    # In another chat, the words name the audit.
    other = make(Model()).decide("chat-b", "ssh to dgx-1 and run sudo systemctl restart nginx, as the last audit said", ADMIN)
    assert other["kind"] == "plan" and other["needs_approval"]
    # The repair loop gets it too.
    service = make(FakeModel([]))
    saved(service.store, "chat-c")
    loop = service.decide("chat-c", "debug the sprouts backend on sprouts-prod-app and fix it", ADMIN)
    assert loop["kind"] == "remediate" and loop["constraints"]["must_approve"] is True
