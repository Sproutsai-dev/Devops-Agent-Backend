"""AWS across every enabled region, with fake clients: global services once, regional ones per region."""

from __future__ import annotations

import pytest

from app.connectors import aws, aws_scan
from app.decide.claude_planner import _check_operation


class Denied(Exception):
    def __init__(self, code="AccessDenied"):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class EndpointConnectionError(Exception):
    pass


class FakeClient:
    def __init__(self, service, region, log, deny=(), absent=()):
        self.service, self.region, self.log = service, region, log
        self.deny, self.absent = deny, absent

    def can_paginate(self, op):
        return False

    def __getattr__(self, op):
        def method(**params):
            self.log.append((self.service, op, self.region))
            if (self.service, op) in self.deny or (self.service, op, self.region) in self.deny:
                raise Denied()
            if (self.service, self.region) in self.absent:
                raise EndpointConnectionError()
            return self.answer(op, params)

        return method

    def answer(self, op, params):
        s, r = self.service, self.region
        if (s, op) == ("ec2", "describe_regions"):
            assert params == {"AllRegions": False}
            return {"Regions": [{"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"}, {"RegionName": "ap-south-1", "OptInStatus": "opt-in-not-required"}, {"RegionName": "me-south-1", "OptInStatus": "opted-in"}]}
        if (s, op) == ("ec2", "describe_instances"):
            if r == "ap-south-1":
                return {"Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": "running"}, "Tags": [{"Key": "Name", "Value": "web"}], "InstanceType": "t3.small"}]}]}
            return {"Reservations": []}
        if (s, op) == ("route53", "list_hosted_zones"):
            return {"HostedZones": [{"Id": "/hostedzone/Z123", "Name": "example.com.", "Config": {"PrivateZone": False}, "ResourceRecordSetCount": 4}]}
        if (s, op) == ("s3", "list_buckets"):
            return {"Buckets": [{"Name": "logs"}, {"Name": "media"}]}
        if (s, op) == ("s3", "get_bucket_location"):
            return {"LocationConstraint": None if params["Bucket"] == "logs" else "ap-south-1"}
        if (s, op) == ("ses", "list_identities"):
            return {"Identities": ["example.com"] if r == "us-east-1" else []}
        if (s, op) == ("ce", "get_cost_and_usage"):
            return {"ResultsByTime": [{"Groups": [{"Keys": ["Amazon EC2"], "Metrics": {"UnblendedCost": {"Amount": "10.5", "Unit": "USD"}}}, {"Keys": ["Amazon S3"], "Metrics": {"UnblendedCost": {"Amount": "2", "Unit": "USD"}}}]}]}
        return {}


def scanner(log, **kw):
    return aws_scan.Scanner(lambda service, region: FakeClient(service, region, log, **kw), "us-east-1", workers=4)


def test_global_once_regional_in_every_enabled_region():
    log = []
    body = scanner(log, deny={("ses", "list_identities", "me-south-1")}, absent={("elasticache", "me-south-1")}).scan()
    assert body["regions"] == ["ap-south-1", "me-south-1", "us-east-1"]
    # Global services are asked once, in us-east-1.
    assert [x for x in log if x[0] == "route53"] == [("route53", "list_hosted_zones", "us-east-1")]
    assert sorted(x[2] for x in log if x[:2] == ("ec2", "describe_instances")) == ["ap-south-1", "me-south-1", "us-east-1"]
    rows = {r["call"]: r for r in body["matrix"]}
    assert rows["ec2.describe_instances"]["access"] == "allowed" and rows["ec2.describe_instances"]["where"] == {"ap-south-1": 1}
    assert rows["ses.list_identities"]["access"] == "partly denied" and rows["ses.list_identities"]["denied_regions"] == ["me-south-1"]
    assert body["results"]["elasticache.describe_cache_clusters"]["me-south-1"]["status"] == "not_offered"
    assert body["cost"]["total"] == 12.5 and body["cost"]["top"][0]["service"] == "Amazon EC2"
    web = aws_scan.items(body, "ec2.describe_instances")
    assert web == [{"id": "i-1", "name": "web", "state": "running", "type": "t3.small", "public_ip": None, "private_ip": None, "region": "ap-south-1"}]
    assert {b["name"]: b["region"] for b in aws_scan.items(body, "s3.list_buckets")} == {"logs": "us-east-1", "media": "ap-south-1"}
    assert aws_scan.items(body, "route53.list_hosted_zones")[0]["id"] == "Z123"


def test_region_list_denied_falls_back_to_default_regions():
    log = []
    body = scanner(log, deny={("ec2", "describe_regions")}).scan(with_cost=False)
    assert set(body["regions"]) == set(aws_scan.DEFAULT_REGIONS)
    assert "ec2:DescribeRegions" in body["region_error"]
    assert "cost" not in body


def test_everything_denied_reads_as_denied_not_empty():
    log = []
    deny = {(s, o) for s, o, _, _ in aws_scan.GLOBAL_PROBES + aws_scan.REGIONAL_PROBES} | {("ce", "get_cost_and_usage")}
    body = scanner(log, deny=deny).scan()
    assert {r["access"] for r in body["matrix"]} == {"denied"}
    assert body["cost"]["status"] == "denied"


def test_region_rules_for_calls():
    assert aws.region_for("route53", "ap-south-1") == "us-east-1"
    assert aws.region_for("ce") == "us-east-1"
    assert aws.region_for("ec2", "ap-south-1") == "ap-south-1"


def test_a_change_must_name_one_region_but_a_read_may_use_all():
    change = {"service": "ec2", "operation": "stop_instances", "params": '{"InstanceIds": ["i-1"]}', "region": ""}
    assert any("must name one region" in e for e in _check_operation("aws.call", change, set(), set()))
    assert any("must name one region" in e for e in _check_operation("aws.call", {**change, "region": "all"}, set(), set()))
    assert not any("region" in e for e in _check_operation("aws.call", {**change, "region": "ap-south-1"}, set(), set()))
    read = {"service": "ec2", "operation": "describe_instances", "params": "{}", "region": "all"}
    assert not any("region" in e for e in _check_operation("aws.call", read, set(), set()))
    dns = {"service": "route53", "operation": "change_resource_record_sets", "params": "{}", "region": ""}
    assert not any("region" in e for e in _check_operation("aws.call", dns, set(), set()))


def test_all_regions_read_runs_everywhere_and_a_change_is_refused(monkeypatch):
    log = []

    class Sess:
        region_name = "us-east-1"

        def client(self, service, region_name=None, **_):
            return FakeClient(service, region_name, log)

    monkeypatch.setattr(aws, "session", lambda force=False: Sess())
    aws_scan.set_cached({"regions": ["us-east-1", "ap-south-1"], "results": {}, "matrix": []})
    try:
        got = aws.call("ec2", "describe_instances", {}, "all")
        assert got["ok"] and set(got["data"]["by_region"]) == {"us-east-1", "ap-south-1"}
        assert "2 of 2 regions" in got["summary"]
        refused = aws.call("ec2", "stop_instances", {"InstanceIds": ["i-1"]}, "all")
        assert not refused["ok"] and "must name one region" in refused["summary"]
    finally:
        aws_scan.set_cached(None)


@pytest.mark.parametrize("flag,connected", [("", True), ("off", False)])
def test_backend_env_keys_are_used_unless_turned_off(monkeypatch, flag, connected):
    monkeypatch.setenv("AWS_ALLOW_IN_TESTS", "1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAFAKEFAKEFAKE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "fake")
    monkeypatch.setenv("AWS_OPS_USE_ENV", flag)
    for name in ("AWS_OPS_PROFILE", "AWS_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(aws, "_vault", lambda name: "")
    sess = aws.session(force=True)
    assert (sess is not None) is connected
    if connected:
        assert "environment" in aws._cached["source"]
    aws._cached.update(session=None, at=0.0)
