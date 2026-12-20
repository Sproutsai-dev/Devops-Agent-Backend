"""Read-only scan of the whole AWS account: global services once, regional services in every enabled region.

AWS has no "global region". Some services are global (IAM, Route 53, CloudFront, Organizations, Cost Explorer,
the S3 bucket list) and are asked once; every other service lives in a region, so it is asked in each region the
account has enabled (``ec2 describe_regions`` without AllRegions skips opt-in regions that are not turned on).
AWS_REGION, when set, is only the endpoint used to list the regions.

Only list/describe/get calls are made here. Each answer is one of:
  {"status": "ok", "count": n, "items": [...]}   the call was allowed
  {"status": "denied", "code": ...}              the identity lacks that read permission
  {"status": "not_offered"}                      the service has no endpoint in that region
  {"status": "error", "code": ...}               anything else (throttling, timeouts)
"""

from __future__ import annotations

import datetime as _dt
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

# Services with one endpoint for the whole account. Their client is made in us-east-1.
GLOBAL_SERVICES = frozenset({"iam", "route53", "route53domains", "cloudfront", "organizations", "ce", "sts", "budgets", "s3control", "globalaccelerator", "shield"})

_DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError", "UnauthorizedException", "Forbidden", "AuthFailure", "OptInRequired", "SubscriptionRequiredException"}
_NOT_OFFERED = {"InvalidAction", "UnknownOperationException", "InvalidClientTokenId"}


def _name_tag(tags: Any) -> str:
    return next((t.get("Value", "") for t in tags or [] if t.get("Key") == "Name"), "")


def _instances(page: dict) -> list[dict]:
    out = []
    for r in page.get("Reservations", []):
        for i in r.get("Instances", []):
            out.append({"id": i.get("InstanceId"), "name": _name_tag(i.get("Tags")) or i.get("InstanceId"), "state": (i.get("State") or {}).get("Name"), "type": i.get("InstanceType"), "public_ip": i.get("PublicIpAddress"), "private_ip": i.get("PrivateIpAddress")})
    return out


# (service, operation, params, how to turn one page into items). Global probes run once; regional ones per region.
GLOBAL_PROBES: list[tuple[str, str, dict, Callable[[dict], list]]] = [
    ("iam", "list_users", {}, lambda p: [{"name": u.get("UserName")} for u in p.get("Users", [])]),
    ("iam", "list_roles", {}, lambda p: [{"name": r.get("RoleName")} for r in p.get("Roles", [])]),
    ("route53", "list_hosted_zones", {}, lambda p: [{"id": z.get("Id", "").split("/")[-1], "name": z.get("Name", "").rstrip("."), "private": (z.get("Config") or {}).get("PrivateZone", False), "records": z.get("ResourceRecordSetCount")} for z in p.get("HostedZones", [])]),
    ("cloudfront", "list_distributions", {}, lambda p: [{"id": d.get("Id"), "domain": d.get("DomainName"), "aliases": (d.get("Aliases") or {}).get("Items", [])} for d in (p.get("DistributionList") or {}).get("Items", []) or []]),
    ("organizations", "describe_organization", {}, lambda p: [{"id": (p.get("Organization") or {}).get("Id")}] if p.get("Organization") else []),
    ("s3", "list_buckets", {}, lambda p: [{"name": b.get("Name"), "region": b.get("BucketRegion", "")} for b in p.get("Buckets", [])]),
]

REGIONAL_PROBES: list[tuple[str, str, dict, Callable[[dict], list]]] = [
    ("ec2", "describe_instances", {}, _instances),
    ("ec2", "describe_volumes", {}, lambda p: [{"id": v.get("VolumeId"), "size_gb": v.get("Size"), "state": v.get("State"), "name": _name_tag(v.get("Tags"))} for v in p.get("Volumes", [])]),
    ("ec2", "describe_vpcs", {}, lambda p: [{"id": v.get("VpcId"), "cidr": v.get("CidrBlock"), "default": v.get("IsDefault", False), "name": _name_tag(v.get("Tags"))} for v in p.get("Vpcs", [])]),
    ("elbv2", "describe_load_balancers", {}, lambda p: [{"name": lb.get("LoadBalancerName"), "dns": lb.get("DNSName"), "type": lb.get("Type"), "state": (lb.get("State") or {}).get("Code")} for lb in p.get("LoadBalancers", [])]),
    ("rds", "describe_db_instances", {}, lambda p: [{"id": d.get("DBInstanceIdentifier"), "engine": d.get("Engine"), "status": d.get("DBInstanceStatus"), "class": d.get("DBInstanceClass")} for d in p.get("DBInstances", [])]),
    ("lambda", "list_functions", {}, lambda p: [{"name": f.get("FunctionName"), "runtime": f.get("Runtime")} for f in p.get("Functions", [])]),
    ("ecs", "list_clusters", {}, lambda p: [{"arn": a, "name": a.split("/")[-1]} for a in p.get("clusterArns", [])]),
    ("eks", "list_clusters", {}, lambda p: [{"name": c} for c in p.get("clusters", [])]),
    ("ses", "list_identities", {}, lambda p: [{"name": i} for i in p.get("Identities", [])]),
    ("cloudwatch", "describe_alarms", {}, lambda p: [{"name": a.get("AlarmName"), "state": a.get("StateValue")} for a in p.get("MetricAlarms", [])]),
    ("sqs", "list_queues", {}, lambda p: [{"url": u, "name": u.rsplit("/", 1)[-1]} for u in p.get("QueueUrls", []) or []]),
    ("sns", "list_topics", {}, lambda p: [{"arn": t.get("TopicArn"), "name": t.get("TopicArn", "").split(":")[-1]} for t in p.get("Topics", [])]),
    ("dynamodb", "list_tables", {}, lambda p: [{"name": t} for t in p.get("TableNames", [])]),
    ("elasticache", "describe_cache_clusters", {}, lambda p: [{"id": c.get("CacheClusterId"), "engine": c.get("Engine"), "status": c.get("CacheClusterStatus")} for c in p.get("CacheClusters", [])]),
]

MAX_ITEMS = 1000

# Regions every account has enabled by default (no opt-in). Used only when ec2:DescribeRegions is not allowed.
DEFAULT_REGIONS = (
    "us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "sa-east-1",
    "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1",
    "ap-south-1", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-southeast-1", "ap-southeast-2",
)


def classify(exc: BaseException) -> dict[str, Any]:
    """One failed call as denied / not_offered / error. Never carries the message's account details."""
    code = ""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = str((response.get("Error") or {}).get("Code") or "")
    name = type(exc).__name__
    if code in _DENIED or "AccessDenied" in code or "Unauthorized" in code:
        return {"status": "denied", "code": code}
    if name in {"EndpointConnectionError", "UnknownEndpointError"} or code in _NOT_OFFERED:
        return {"status": "not_offered", "code": code or name}
    return {"status": "error", "code": code or name}


def _run(client: Any, operation: str, params: dict, parse: Callable[[dict], list]) -> dict[str, Any]:
    items: list = []
    try:
        if client.can_paginate(operation):
            pages = client.get_paginator(operation).paginate(**params, PaginationConfig={"MaxItems": MAX_ITEMS})
        else:
            pages = [getattr(client, operation)(**params)]
        for page in pages:
            items.extend(parse(page))
            if len(items) >= MAX_ITEMS:
                break
    except Exception as exc:  # each probe stands alone: one denied service never hides the others
        return classify(exc)
    return {"status": "ok", "count": len(items), "items": items[:MAX_ITEMS]}


class Scanner:
    """client_factory(service, region) -> a boto3 client. Tests pass a fake."""

    def __init__(self, client_factory: Callable[[str, str], Any], home_region: str = "us-east-1", workers: int = 16):
        self.client_factory = client_factory
        self.home = home_region or "us-east-1"
        self.workers = workers
        self._lock = threading.Lock()
        self._clients: dict[tuple[str, str], Any] = {}

    def client(self, service: str, region: str) -> Any:
        # boto3 client creation is not thread-safe; the clients themselves are.
        with self._lock:
            key = (service, region)
            if key not in self._clients:
                self._clients[key] = self.client_factory(service, region)
            return self._clients[key]

    def regions(self) -> tuple[list[str], str]:
        """Enabled regions (opt-in regions that are not turned on are left out), and an error when they could not be listed."""
        try:
            answer = self.client("ec2", self.home).describe_regions(AllRegions=False)
        except Exception as exc:
            regions = sorted(set(DEFAULT_REGIONS) | {self.home})
            return regions, f"could not list regions ({classify(exc).get('code')}, needs ec2:DescribeRegions); scanned the {len(regions)} regions every account has by default"
        names = sorted(r["RegionName"] for r in answer.get("Regions", []) if r.get("OptInStatus") in (None, "opt-in-not-required", "opted-in"))
        return names or [self.home], ""

    def _bucket_regions(self, results: dict) -> None:
        """S3 buckets are listed globally but live in a region: s3:GetBucketLocation fills it in (left empty when denied)."""
        answer = (results.get("s3.list_buckets") or {}).get("global") or {}
        buckets = [b for b in answer.get("items") or [] if not b.get("region")][:300]
        if not buckets:
            return
        client = self.client("s3", "us-east-1")

        def where(bucket: dict) -> None:
            try:
                bucket["region"] = client.get_bucket_location(Bucket=bucket["name"]).get("LocationConstraint") or "us-east-1"
            except Exception:
                bucket["region"] = ""

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            list(pool.map(where, buckets))

    def cost(self, days: int = 30) -> dict[str, Any]:
        """Cost Explorer total and top services for the last `days` days. One request (AWS bills it at $0.01)."""
        end = _dt.date.today()
        start = end - _dt.timedelta(days=days)
        try:
            answer = self.client("ce", "us-east-1").get_cost_and_usage(
                TimePeriod={"Start": start.isoformat(), "End": end.isoformat()},
                Granularity="MONTHLY",
                Metrics=["UnblendedCost"],
                GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
            )
        except Exception as exc:
            return classify(exc)
        by_service: dict[str, float] = {}
        unit = "USD"
        for period in answer.get("ResultsByTime", []):
            for group in period.get("Groups", []):
                amount = (group.get("Metrics") or {}).get("UnblendedCost") or {}
                unit = amount.get("Unit") or unit
                by_service[group["Keys"][0]] = by_service.get(group["Keys"][0], 0.0) + float(amount.get("Amount") or 0)
        top = sorted(by_service.items(), key=lambda kv: -kv[1])[:10]
        return {"status": "ok", "total": round(sum(by_service.values()), 2), "unit": unit, "days": days, "top": [{"service": k, "amount": round(v, 2)} for k, v in top]}

    def scan(self, with_cost: bool = True) -> dict[str, Any]:
        started = time.time()
        regions, region_error = self.regions()
        jobs: list[tuple[str, str, str, dict, Callable]] = [("global", s, o, p, f) for s, o, p, f in GLOBAL_PROBES]
        jobs += [(r, s, o, p, f) for r in regions for s, o, p, f in REGIONAL_PROBES]

        def one(job):
            region, service, operation, params, parse = job
            try:
                client = self.client(service, "us-east-1" if region == "global" else region)
            except Exception as exc:
                return job, classify(exc)
            return job, _run(client, operation, params, parse)

        results: dict[str, dict[str, dict[str, Any]]] = {}
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            for (region, service, operation, _, _), answer in pool.map(one, jobs):
                results.setdefault(f"{service}.{operation}", {})[region] = answer
        self._bucket_regions(results)
        body: dict[str, Any] = {"regions": regions, "region_error": region_error, "results": results, "seconds": round(time.time() - started, 1), "scanned_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")}
        if with_cost:
            body["cost"] = self.cost()
        body["matrix"] = matrix(results)
        return body


def matrix(results: dict[str, dict[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    """Per call: allowed / denied / partly, the regions where resources exist, and the total count."""
    rows = []
    for call, by_region in results.items():
        statuses = {a.get("status") for a in by_region.values()}
        allowed = [r for r, a in by_region.items() if a.get("status") == "ok"]
        denied = [r for r, a in by_region.items() if a.get("status") == "denied"]
        errors = {r: a.get("code") for r, a in by_region.items() if a.get("status") == "error"}
        total = sum(a.get("count", 0) for a in by_region.values() if a.get("status") == "ok")
        where = {r: a["count"] for r, a in by_region.items() if a.get("status") == "ok" and a.get("count")}
        if allowed and not denied:
            access = "allowed"
        elif denied and not allowed:
            access = "denied"
        elif allowed and denied:
            access = "partly denied"
        elif statuses == {"not_offered"}:
            access = "not offered"
        else:
            access = "error"
        rows.append({"call": call, "access": access, "count": total, "where": where, "denied_regions": denied, "errors": errors})
    return rows


# Cached scan for the planner and the knowledge refresher ------------------------------------------------

_cache: dict[str, Any] = {"at": 0.0, "body": None}
_cache_lock = threading.Lock()


def cached_scan(session: Any = None, max_age: float = 900.0, with_cost: bool = False) -> Optional[dict[str, Any]]:
    """The account scan, at most `max_age` seconds old. None when AWS is not connected."""
    if _cache["body"] is not None and time.time() - _cache["at"] < max_age:
        return _cache["body"]
    with _cache_lock:
        if _cache["body"] is not None and time.time() - _cache["at"] < max_age:
            return _cache["body"]
        if session is None:
            from app.connectors.aws import read_session as get_session

            session = get_session()
        if session is None:
            return None
        from botocore.config import Config

        cfg = Config(connect_timeout=5, read_timeout=20, retries={"max_attempts": 3, "mode": "adaptive"})
        body = Scanner(lambda service, region: session.client(service, region_name=region, config=cfg), session.region_name or "us-east-1").scan(with_cost=with_cost)
        _cache.update(at=time.time(), body=body)
        return body


def set_cached(body: Optional[dict[str, Any]]) -> None:
    """Tests: pin the scan."""
    _cache.update(at=time.time() + 10**6 if body is not None else 0.0, body=body)


def items(body: dict[str, Any], call: str) -> list[dict[str, Any]]:
    """Every item of one call across regions, each with its region."""
    out = []
    for region, answer in ((body or {}).get("results") or {}).get(call, {}).items():
        for item in answer.get("items") or []:
            out.append({**item, "region": item.get("region") or ("" if region == "global" and call.startswith("s3.") else region)})
    return out
