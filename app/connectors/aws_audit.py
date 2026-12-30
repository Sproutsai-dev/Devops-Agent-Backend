"""The AWS part of the security audit. Only list/describe/get/lookup calls are made; nothing here changes the account.

A finding is a plain dict (rule, severity, area, target, title, evidence, risk, solution, and optionally commands, fix,
effect, sure). The engine gives it its id and joins the open ports with what listens inside the servers
(engine/lib/audit). The steps in "fix" are only a proposal: they run after an admin approves them.
"""

from __future__ import annotations

import datetime as _dt
import json
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional

from app.connectors import aws_audit_more
from app.connectors.aws_scan import Scanner, classify

EVERYONE = {"0.0.0.0/0", "::/0"}
_GROUPS = {"http://acs.amazonaws.com/groups/global/AllUsers": "everyone", "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "every AWS customer"}
_BLOCK = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
MAX_BUCKETS = 300


def _step(service: str, operation: str, params: dict[str, Any], region: str = "", undo: Optional[tuple[str, dict[str, Any]]] = None) -> dict[str, Any]:
    args = {"service": service, "operation": operation, "params": json.dumps(params, sort_keys=True), "region": region}
    if undo:
        args["undo"] = json.dumps({"service": service, "operation": undo[0], "params": undo[1]}, sort_keys=True)
    return {"tool": "aws.call", "args": args}


def _name(tags: Any, fallback: str) -> str:
    return next((str(t.get("Value")) for t in tags or [] if t.get("Key") == "Name" and t.get("Value")), fallback)


def _code(exc: BaseException) -> str:
    return str(classify(exc).get("code") or type(exc).__name__)


class Audit:
    """client_factory(service, region) -> a boto3 client. Tests pass a fake."""

    def __init__(self, client_factory: Any, home_region: str = "us-east-1"):
        self.scan = Scanner(client_factory, home_region)
        self.home = home_region or "us-east-1"
        self.findings: list[dict[str, Any]] = []
        self.checked: list[str] = []
        self.missing: list[str] = []
        self.refused: dict[str, str] = {}
        self.exposures: list[dict[str, Any]] = []
        self.ips: set[str] = set()
        self.ips_complete = True
        self.zones: list[dict[str, Any]] = []
        self.services: list[dict[str, str]] = []
        self.seen: dict[str, list[str]] = {}
        self.inventory: dict[str, int] = {}
        self.coverage: list[dict[str, Any]] = []

    # Reading ----------------------------------------------------------------------------------------------

    def _pages(self, service: str, region: str, operation: str, key: str, **params: Any) -> list[dict[str, Any]]:
        client = self.scan.client(service, region)
        if client.can_paginate(operation):
            pages = client.get_paginator(operation).paginate(**params, PaginationConfig={"MaxItems": 5000})
        else:
            pages = [getattr(client, operation)(**params)]
        rows: list[dict[str, Any]] = []
        for page in pages:
            rows.extend(page.get(key) or [])
        return rows

    def _read(self, service: str, region: str, operation: str, key: str, **params: Any) -> Optional[list[dict[str, Any]]]:
        """The rows, or None when AWS did not allow or answer the read (kept for the report)."""
        try:
            return self._pages(service, region, operation, key, **params)
        except Exception as exc:  # one refused service never hides the others
            if classify(exc)["status"] != "not_offered":
                self.refused[f"{service}.{operation}"] = _code(exc)
            return None

    def _one(self, service: str, region: str, operation: str, absent: tuple[str, ...] = (), **params: Any) -> Any:
        """One answer; {} when AWS says the setting does not exist; None when it could not be read."""
        try:
            return getattr(self.scan.client(service, region), operation)(**params)
        except Exception as exc:
            code = _code(exc)
            if code in absent:
                return {}
            self.refused[f"{service}.{operation}"] = code
            return None

    def add(self, **finding: Any) -> None:
        self.findings.append({k: v for k, v in finding.items() if v is not None})

    def cover(self, part: str, count: Optional[int], *calls: str, note: str = "") -> None:
        """One row of the coverage table. None, or a refused call the part needs, means it was not fully read."""
        refused = sorted(c for c in self.refused if any(c.startswith(x) for x in calls))
        state = "not checked" if count is None or (refused and not count) else "partly" if refused else "checked"
        self.coverage.append({"part": part, "count": count or 0, "state": state, "note": f"AWS refused {', '.join(refused[:4])}" if refused else note if count is not None else "AWS refused the read"})

    # The checks -------------------------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        regions, problem = self.scan.regions()
        if problem:
            self.missing.append(f"AWS: {problem}.")
        counts = {"instances": 0, "groups": 0, "databases": 0, "balancers": 0, "networks": 0, "functions": 0, "clusters": 0, "registries": 0, "caches": 0, "search": 0, "tables": 0, "queues": 0, "secrets": 0, "warehouses": 0, "drives": 0}
        jobs = [(self._region, r) for r in regions]
        with ThreadPoolExecutor(max_workers=12) as pool:
            done = [pool.submit(work, region) for work, region in jobs]
            rest = [pool.submit(work) for work in (self._buckets, self._iam, self._trail, self._route53)]
            for future in done:
                for key, value in future.result().items():
                    counts[key] += value
            for future in rest:
                future.result()
        self.checked.insert(0, f"{counts['instances']} EC2 instances, {counts['groups']} security groups, {counts['databases']} RDS databases and {counts['balancers']} load balancers in {len(regions)} regions")
        aws_audit_more.account(self, counts["balancers"], len(self.exposures))
        self._cover(counts)
        denied = sorted(call for call, code in self.refused.items())
        if denied:
            self.missing.append(f"AWS did not let the agent read {', '.join(denied[:8])}{f' and {len(denied) - 8} more' if len(denied) > 8 else ''}. The managed policy SecurityAudit on the agent's AWS login allows these reads.")
        return {"findings": self.findings, "checked": self.checked, "missing": self.missing, "exposures": self.exposures, "ips": sorted(self.ips), "ips_complete": self.ips_complete, "zones": self.zones, "services": self.services, "coverage": self.coverage}

    def _cover(self, n: dict[str, int]) -> None:
        self.cover("EC2 servers, public addresses and disks", n["instances"], "ec2.describe_instances", "ec2.describe_addresses", "ec2.describe_network_interfaces", "ec2.describe_volumes", note="seen from the outside. The inside is listed under Servers")
        self.cover("Security groups, networks and flow logs", n["groups"], "ec2.describe_security_groups", "ec2.describe_vpcs", "ec2.describe_flow_logs", note="incoming TCP and UDP, and outgoing")
        self.cover("Load balancers", n["balancers"], "elbv2.")
        self.cover("S3 buckets", len(self._names("buckets")), "s3.", "s3control.", note="public access only. File contents are never read")
        self.cover("Databases: RDS, DynamoDB, ElastiCache, OpenSearch, Redshift", n["databases"] + n["tables"] + n["caches"] + n["search"] + n["warehouses"], "rds.", "dynamodb.", "elasticache.", "opensearch.", "redshift.", note="rows are never read")
        self.cover("Lambda, EKS and container images", n["functions"] + n["clusters"] + n["registries"], "lambda.", "eks.", "ecr.")
        self.cover("Queues, topics, secrets and shared drives", n["queues"] + n["secrets"] + n["drives"], "sqs.", "sns.", "secretsmanager.", "efs.", note="only names and dates of secrets")
        self.cover("Attack detection (GuardDuty) and the activity log (CloudTrail)", 1, "guardduty.", "cloudtrail.")
        self.cover("Route 53 zones", len(self.zones), "route53.")

    def _names(self, what: str) -> list[str]:
        return self.seen.get(what, [])

    def _region(self, region: str) -> dict[str, int]:
        instances = [i for r in self._read("ec2", region, "describe_instances", "Reservations") or [] for i in r.get("Instances") or [] if (i.get("State") or {}).get("Name") != "terminated"]
        groups = self._read("ec2", region, "describe_security_groups", "SecurityGroups") or []
        addresses = self._read("ec2", region, "describe_addresses", "Addresses")
        cards = self._read("ec2", region, "describe_network_interfaces", "NetworkInterfaces")
        if addresses is None or cards is None:
            self.ips_complete = False
        for address in addresses or []:
            if address.get("PublicIp"):
                self.ips.add(address["PublicIp"])
            if address.get("PublicIp") and not address.get("AssociationId"):
                self.add(rule="unused-ip", severity="low", area="Exposure", target=address["PublicIp"], title=f"The public IP {address['PublicIp']} is attached to nothing", evidence=f"Elastic IP {address.get('AllocationId', '')} in {region} has no instance or network card.", risk="It costs money, and the next machine it is attached to is public at once.", solution=["Check that no DNS record points at it.", "Release it."], commands=[f"aws ec2 release-address --allocation-id {address.get('AllocationId', '')} --region {region}"], effect="The address cannot be got back after it is released.")
        for card in cards or []:
            public = (card.get("Association") or {}).get("PublicIp")
            if public:
                self.ips.add(public)
        self._open_ports(region, instances, groups)
        old = [i for i in instances if (i.get("MetadataOptions") or {}).get("HttpTokens") == "optional" and (i.get("MetadataOptions") or {}).get("HttpEndpoint") != "disabled"]
        for i in old:
            name = _name(i.get("Tags"), i["InstanceId"])
            self.add(rule="imds-v1", severity="medium", area="Access", target=name, title=f"{name} gives out its AWS login over the old metadata service", evidence=f"{i['InstanceId']} in {region} still answers IMDSv1 requests{', and it has an AWS role' if i.get('IamInstanceProfile') else ''}.", risk="A web app on this server that can be tricked into opening an address hands its AWS keys to the attacker. This is how many large leaks started.", solution=["Check that the AWS tools on the server are recent.", "Require the new version, IMDSv2."], fix=[_step("ec2", "modify_instance_metadata_options", {"InstanceId": i["InstanceId"], "HttpTokens": "required"}, region, ("modify_instance_metadata_options", {"InstanceId": i["InstanceId"], "HttpTokens": "optional"}))], effect="Very old AWS SDKs on this server (before 2020) can no longer get their login.")
        volumes = self._read("ec2", region, "describe_volumes", "Volumes") or []
        plain = [v for v in volumes if not v.get("Encrypted")]
        if plain:
            self.add(rule="ebs-plain", severity="low", area="Configuration", target=f"EC2 disks in {region}", title=f"{len(plain)} disks in {region} are not encrypted", evidence=", ".join(v["VolumeId"] for v in plain[:8]), risk="A copied snapshot of such a disk can be read by whoever gets it.", solution=["Turn on encryption by default, so new disks are encrypted.", "Copy the old disks to encrypted ones at the next maintenance."], fix=[_step("ec2", "enable_ebs_encryption_by_default", {}, region, ("disable_ebs_encryption_by_default", {}))], effect="Only new disks change. The old ones stay as they are until they are copied.")
        self._snapshots(region)
        databases = self._databases(region)
        balancers = self._balancers(region)
        self._guard_duty(region, busy=bool(instances or databases or balancers))
        return {"instances": len(instances), "groups": len(groups), "databases": databases, "balancers": balancers, **aws_audit_more.region(self, region, groups, instances)}

    def _open_ports(self, region: str, instances: list[dict[str, Any]], groups: list[dict[str, Any]]) -> None:
        by_id = {g["GroupId"]: g for g in groups}
        users: dict[str, list[str]] = {}
        for i in instances:
            for g in i.get("SecurityGroups") or []:
                users.setdefault(g["GroupId"], []).append(_name(i.get("Tags"), i["InstanceId"]))
        for i in instances:
            if not i.get("PublicIpAddress"):
                continue
            rules, names, shared, udp = [], [], set(), []
            for ref in i.get("SecurityGroups") or []:
                group = by_id.get(ref["GroupId"]) or {}
                for perm in group.get("IpPermissions") or []:
                    if perm.get("IpProtocol") not in {"-1", "tcp", "udp"}:
                        continue
                    cidrs = [r["CidrIp"] for r in perm.get("IpRanges") or [] if r.get("CidrIp") in EVERYONE]
                    cidrs6 = [r["CidrIpv6"] for r in perm.get("Ipv6Ranges") or [] if r.get("CidrIpv6") in EVERYONE]
                    # Two halves are the whole internet too.
                    halves = {r.get("CidrIp") for r in perm.get("IpRanges") or []}
                    if {"0.0.0.0/1", "128.0.0.0/1"} <= halves:
                        cidrs += ["0.0.0.0/1", "128.0.0.0/1"]
                    if not cidrs and not cidrs6:
                        continue
                    whole = perm.get("IpProtocol") == "-1"
                    low, high = (0, 65535) if whole else (int(perm.get("FromPort", 0)), int(perm.get("ToPort", 65535)))
                    if perm["IpProtocol"] in {"udp", "-1"}:
                        udp.append([low, high])
                    if perm["IpProtocol"] == "udp":
                        names.append(f"security group {group.get('GroupName') or ref['GroupId']} allows UDP {low}-{high} from anywhere")
                        continue
                    rules.append({"group": ref["GroupId"], "region": region, "protocol": perm["IpProtocol"], "from": low, "to": high, "cidrs": cidrs, "cidrs6": cidrs6})
                    names.append(f"security group {group.get('GroupName') or ref['GroupId']} allows {'every port' if whole else low if low == high else f'{low}-{high}'} from anywhere")
                    shared.update(users.get(ref["GroupId"], []))
            if rules or udp:
                self.exposures.append({"udp": udp, "machine": _name(i.get("Tags"), i["InstanceId"]), "ip": i["PublicIpAddress"], "rules": rules, "names": sorted(set(names)), "shared": sorted(shared)})

    def _snapshots(self, region: str) -> None:
        for snap in self._read("ec2", region, "describe_snapshots", "Snapshots", OwnerIds=["self"], RestorableByUserIds=["all"]) or []:
            sid = snap["SnapshotId"]
            perm = {"SnapshotId": sid, "Attribute": "createVolumePermission", "GroupNames": ["all"]}
            self.add(rule="public-snapshot", severity="critical", area="Data leak", target=sid, title=f"Anyone with an AWS account can copy the disk snapshot {sid}", evidence=f"It is shared with everyone. {snap.get('Description') or ''} {snap.get('VolumeSize', '?')} GB in {region}.", risk="The whole disk, with every file and password on it, can be copied by strangers.", solution=["Stop sharing it.", "Treat every password and key on that disk as leaked, and change them."], fix=[_step("ec2", "modify_snapshot_attribute", {**perm, "OperationType": "remove"}, region, ("modify_snapshot_attribute", {**perm, "OperationType": "add"}))], effect="Other accounts that copy this snapshot on purpose can no longer do it.")
        for image in self._read("ec2", region, "describe_images", "Images", Owners=["self"]) or []:
            if image.get("Public"):
                iid = image["ImageId"]
                everyone = [{"Group": "all"}]
                self.add(rule="public-image", severity="critical", area="Data leak", target=iid, title=f"Anyone can start a server from your image {image.get('Name') or iid}", evidence=f"The image {iid} in {region} is public.", risk="Everything inside the image, code and passwords too, can be read by strangers.", solution=["Make it private.", "Change every password and key that is inside it."], fix=[_step("ec2", "modify_image_attribute", {"ImageId": iid, "LaunchPermission": {"Remove": everyone}}, region, ("modify_image_attribute", {"ImageId": iid, "LaunchPermission": {"Add": everyone}}))], effect="Other accounts can no longer start servers from it.")

    def _databases(self, region: str) -> int:
        rows = self._read("rds", region, "describe_db_instances", "DBInstances") or []
        for db in rows:
            name = db["DBInstanceIdentifier"]
            self.services.append({"name": name, "host": f"{name}.", "kind": "database", "source": "aws"})

            def change(now: dict[str, Any], back: dict[str, Any], name: str = name) -> list[dict[str, Any]]:
                base = {"DBInstanceIdentifier": name, "ApplyImmediately": True}
                return [_step("rds", "modify_db_instance", {**base, **now}, region, ("modify_db_instance", {**base, **back}))]

            if db.get("PubliclyAccessible"):
                self.add(rule="rds-public", severity="high", area="Exposure", target=name, title=f"The database {name} has a public address", evidence=f"{db.get('Engine')} at {(db.get('Endpoint') or {}).get('Address', '')} in {region} is set to publicly accessible. Its security groups decide who gets through.", risk="One wrong firewall rule puts the database on the internet.", solution=["Check that no app or person connects to it from outside AWS.", "Turn public access off and connect over the private network."], fix=change({"PubliclyAccessible": False}, {"PubliclyAccessible": True}), effect="Anything that connects from outside the AWS network is cut off.")
            if not db.get("StorageEncrypted"):
                self.add(rule="rds-plain", severity="medium", area="Configuration", target=name, title=f"The database {name} is not encrypted on disk", evidence=f"Storage encryption is off ({region}).", risk="A leaked snapshot can be read by anybody.", solution=["Make a snapshot, copy it with encryption on, and restore the database from the copy.", "Move the apps to the new database at a quiet moment."], effect="The move needs a short time in which nobody writes to the database.")
            if db.get("BackupRetentionPeriod") == 0 and not db.get("ReadReplicaSourceDBInstanceIdentifier"):
                self.add(rule="rds-no-backup", severity="high", area="Configuration", target=name, title=f"The database {name} has no backups", evidence="Automatic backups are off.", risk="After a mistake or an attack the data is gone.", solution=["Turn on daily backups and keep them for 7 days."], fix=change({"BackupRetentionPeriod": 7}, {"BackupRetentionPeriod": 0}), effect="Turning backups on can restart the database for a few minutes. Do it at a quiet moment.")
        for snap in self._read("rds", region, "describe_db_snapshots", "DBSnapshots", SnapshotType="public", IncludePublic=False) or []:
            sid = snap["DBSnapshotIdentifier"]
            who = {"DBSnapshotIdentifier": sid, "AttributeName": "restore"}
            self.add(rule="public-db-snapshot", severity="critical", area="Data leak", target=sid, title=f"Anyone with an AWS account can restore your database snapshot {sid}", evidence=f"The snapshot of {snap.get('DBInstanceIdentifier')} in {region} is public.", risk="The whole database can be copied by strangers.", solution=["Make it private.", "Treat the data in it as leaked."], fix=[_step("rds", "modify_db_snapshot_attribute", {**who, "ValuesToRemove": ["all"]}, region, ("modify_db_snapshot_attribute", {**who, "ValuesToAdd": ["all"]}))], effect="Other accounts can no longer restore it.")
        return len(rows)

    def _balancers(self, region: str) -> int:
        rows = self._read("elbv2", region, "describe_load_balancers", "LoadBalancers") or []
        for lb in rows:
            if lb.get("Type") != "application" or lb.get("Scheme") != "internet-facing":
                continue
            for listener in self._read("elbv2", region, "describe_listeners", "Listeners", LoadBalancerArn=lb["LoadBalancerArn"]) or []:
                kinds = [a.get("Type") for a in listener.get("DefaultActions") or []]
                if listener.get("Protocol") == "HTTP" and "forward" in kinds:
                    self.add(rule="lb-http", severity="medium", area="Configuration", target=lb["LoadBalancerName"], title=f"The load balancer {lb['LoadBalancerName']} passes on plain HTTP", evidence=f"Port {listener.get('Port')} forwards to the app without sending the visitor to HTTPS ({region}).", risk="Passwords and sessions can be read on the way.", solution=["Check that it has an HTTPS listener with a certificate.", "Change the HTTP listener to redirect to HTTPS."], commands=[f"aws elbv2 modify-listener --region {region} --listener-arn {listener.get('ListenerArn')} --default-actions 'Type=redirect,RedirectConfig={{Protocol=HTTPS,Port=443,StatusCode=HTTP_301}}'"], effect="Clients that only speak HTTP stop working.")
        return len(rows)

    def _guard_duty(self, region: str, busy: bool) -> None:
        detectors = self._read("guardduty", region, "list_detectors", "DetectorIds")
        if detectors is None:
            return
        if not detectors:
            if busy:
                self.add(rule="no-guardduty", severity="medium", area="Monitoring", target=f"AWS {region}", title=f"Nobody watches AWS for attacks in {region}", evidence="GuardDuty, AWS's threat detection, is off in a region you use.", risk="Stolen keys, crypto miners and break-ins stay unseen.", solution=["Turn on GuardDuty. It costs a few dollars a month for a small account."], fix=[_step("guardduty", "create_detector", {"Enable": True}, region)], effect="It only reads logs. It adds a monthly cost.")
            return
        for detector in detectors:
            ids = self._read("guardduty", region, "list_findings", "FindingIds", DetectorId=detector, FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}}) or []
            if not ids:
                continue
            answer = self._one("guardduty", region, "get_findings", DetectorId=detector, FindingIds=ids[:50]) or {}
            for item in answer.get("Findings") or []:
                level = float(item.get("Severity") or 0)
                about = item.get("Resource") or {}
                target = (about.get("InstanceDetails") or {}).get("InstanceId") or (about.get("AccessKeyDetails") or {}).get("UserName") or about.get("ResourceType") or "AWS account"
                self.add(rule=f"guardduty:{item.get('Type')}", severity="critical" if level >= 7 else "high" if level >= 4 else "medium", area="Attack signs", target=str(target), title=str(item.get("Title") or item.get("Type")), evidence=f"{str(item.get('Description') or '')[:400]} Last seen {str((item.get('Service') or {}).get('EventLastSeen') or item.get('UpdatedAt') or '')[:16]}, {(item.get('Service') or {}).get('Count', 1)} times, in {region}.", risk="AWS's threat detection saw this happen. It is not only a setting.", solution=["Check whether you or a known tool did this.", "If not, cut the server or key off first, then change every key and password it could read.", "Archive the finding in GuardDuty when it is handled."])

    def _buckets(self) -> None:
        rows = self._read("s3", self.home, "list_buckets", "Buckets")
        if rows is None:
            return
        self.seen["buckets"] = [b["Name"] for b in rows]
        self.services += [{"name": b["Name"], "host": f"{b['Name']}.s3", "kind": "storage", "source": "aws"} for b in rows]
        whole = self._account_block()
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda bucket: self._bucket(bucket, whole), rows[:MAX_BUCKETS]))
        self.checked.append(f"{min(len(rows), MAX_BUCKETS)} S3 buckets")
        if len(rows) > MAX_BUCKETS:
            self.missing.append(f"AWS: only the first {MAX_BUCKETS} of {len(rows)} buckets were checked.")

    def _account_block(self) -> dict[str, Any]:
        account = (self._one("sts", self.home, "get_caller_identity") or {}).get("Account")
        if not account:
            return {}
        answer = self._one("s3control", self.home, "get_public_access_block", ("NoSuchPublicAccessBlockConfiguration",), AccountId=account) or {}
        return answer.get("PublicAccessBlockConfiguration") or {}

    def _bucket(self, bucket: dict[str, Any], whole: dict[str, Any]) -> None:
        name = bucket["Name"]
        region = bucket.get("BucketRegion") or self.home
        got = self._one("s3", region, "get_public_access_block", ("NoSuchPublicAccessBlockConfiguration",), Bucket=name)
        own = (got or {}).get("PublicAccessBlockConfiguration") or {}
        block = {k: bool(own.get(k) or whole.get(k)) for k in _BLOCK}
        policy = self._one("s3", region, "get_bucket_policy_status", ("NoSuchBucketPolicy",), Bucket=name)
        acl = self._one("s3", region, "get_bucket_acl", Bucket=name)
        by_policy = bool(((policy or {}).get("PolicyStatus") or {}).get("IsPublic")) and not block["RestrictPublicBuckets"]
        grants = [] if block["IgnorePublicAcls"] else [f"{_GROUPS[uri]} may {str(g.get('Permission')).lower()}" for g in (acl or {}).get("Grants") or [] if (uri := (g.get("Grantee") or {}).get("URI")) in _GROUPS]
        undo = ("put_public_access_block", {"Bucket": name, "PublicAccessBlockConfiguration": {k: bool(own.get(k)) for k in _BLOCK}}) if own else ("delete_public_access_block", {"Bucket": name})
        fix = [_step("s3", "put_public_access_block", {"Bucket": name, "PublicAccessBlockConfiguration": _BLOCK}, region, undo)] if got is not None else None
        if by_policy or grants:
            how = ([f"its policy lets everyone in"] if by_policy else []) + grants
            self.add(rule="public-bucket", severity="critical", area="Data leak", target=name, title=f"The S3 bucket {name} is public", evidence=f"{'; '.join(how)}. Region {region}.", risk="Its files can be read, and with a write grant changed, without signing in.", solution=["Check whether a website serves files from it. If so, put CloudFront in front of it instead.", "Block all public access on the bucket."], fix=fix, effect="Pages or apps that load files from it without signing in stop showing them.")
        elif got is not None and not all(block.values()):
            self.add(rule="bucket-block-off", severity="low", area="Data leak", target=name, title=f"The S3 bucket {name} can be made public by mistake", evidence=f"Block public access is not fully on. The bucket is not public now. Region {region}.", risk="One wrong policy or upload setting makes its files readable by everyone.", solution=["Block all public access on the bucket."], fix=fix, effect="Nothing that works today changes, because the bucket is not public.")

    def _iam(self) -> None:
        summary = (self._one("iam", self.home, "get_account_summary") or {}).get("SummaryMap")
        if summary:
            if summary.get("AccountAccessKeysPresent"):
                self.add(rule="root-key", severity="critical", area="Access", target="AWS root user", title="The AWS root user has access keys", evidence="The account summary shows an active root access key.", risk="Whoever has this key owns the whole account, and no policy can stop them.", solution=["Find what uses it, and give that its own IAM role.", "Sign in as root and delete the key under Security credentials."])
            if not summary.get("AccountMFAEnabled"):
                self.add(rule="root-mfa", severity="critical", area="Access", target="AWS root user", title="The AWS root user has no second sign-in factor", evidence="The account summary shows MFA off for root.", risk="A guessed or stolen password is enough to take the whole account.", solution=["Sign in as root and add an MFA device under Security credentials. Only you can do this."])
        users = self._read("iam", self.home, "list_users", "Users")
        if users is None:
            return
        now = _dt.datetime.now(_dt.timezone.utc)
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(lambda user: self._user(user["UserName"], now), users[:300]))
        policy = self._one("iam", self.home, "get_account_password_policy", ("NoSuchEntity",))
        if policy is not None and int((policy.get("PasswordPolicy") or {}).get("MinimumPasswordLength") or 0) < 12:
            self.add(rule="iam-password-policy", severity="low", area="Access", target="AWS password rules", title="AWS allows short passwords", evidence="There is no password policy, or it allows fewer than 12 characters.", risk="Short passwords are guessed quickly.", solution=["Require at least 14 characters."], commands=["aws iam update-account-password-policy --minimum-password-length 14"])
        self.checked.append(f"{len(users)} IAM users and the root user")

    def _user(self, name: str, now: _dt.datetime) -> None:
        login = self._one("iam", self.home, "get_login_profile", ("NoSuchEntity",), UserName=name)
        if login and not (self._read("iam", self.home, "list_mfa_devices", "MFADevices", UserName=name) or []) and "iam.list_mfa_devices" not in self.refused:
            self.add(rule="user-mfa", severity="high", area="Access", target=name, title=f"The AWS user {name} signs in with only a password", evidence="It can use the AWS console and has no MFA device.", risk="A stolen password is enough to get in.", solution=[f"Ask {name} to add an MFA device under Security credentials.", "Take the console password away if nobody uses it."], commands=[f"aws iam delete-login-profile --user-name {name}"])
        for key in self._read("iam", self.home, "list_access_keys", "AccessKeyMetadata", UserName=name) or []:
            made = key.get("CreateDate")
            if key.get("Status") != "Active" or not isinstance(made, _dt.datetime):
                continue
            days = (now - made).days
            if days < 180:
                continue
            used = ((self._one("iam", self.home, "get_access_key_last_used", AccessKeyId=key["AccessKeyId"]) or {}).get("AccessKeyLastUsed") or {}).get("LastUsedDate")
            idle = (now - used).days if isinstance(used, _dt.datetime) else None
            said = "never used" if idle is None else f"last used {idle} days ago"
            self.add(rule=f"old-key:{key['AccessKeyId'][-4:]}", severity="medium", area="Access", target=name, title=f"The AWS key of {name} is {days} days old", evidence=f"The key ending in {key['AccessKeyId'][-4:]} is active, {said}.", risk="Old keys end up in code, laptops and backups. Whoever finds one can use it.", solution=["Delete it if nothing uses it." if idle is None or idle > 90 else "Make a new key, put it where the old one is used, and check that all works.", "Then turn the old key off, and delete it a week later."], commands=[f"aws iam update-access-key --user-name {name} --access-key-id {key['AccessKeyId']} --status Inactive"], effect="Whatever still uses this key loses access to AWS.")

    def _trail(self) -> None:
        trails = self._one("cloudtrail", self.home, "describe_trails")
        if trails is None:
            return
        good = []
        for trail in trails.get("trailList") or []:
            status = self._one("cloudtrail", trail.get("HomeRegion") or self.home, "get_trail_status", Name=trail.get("TrailARN") or trail.get("Name"))
            if trail.get("IsMultiRegionTrail") and (status or {}).get("IsLogging"):
                good.append(trail)
        if not good and "cloudtrail.get_trail_status" not in self.refused:
            self.add(rule="no-cloudtrail", severity="high", area="Monitoring", target="AWS account", title="AWS does not keep a full record of who did what", evidence="No CloudTrail trail covers every region and is logging.", risk="After an attack nobody can see what was done with a stolen key. AWS itself only shows the last 90 days.", solution=["Make one trail for all regions that writes to its own private bucket."], commands=["aws cloudtrail create-trail --name all-regions --s3-bucket-name <bucket> --is-multi-region-trail --enable-log-file-validation", "aws cloudtrail start-logging --name all-regions"], effect="It adds a small storage cost.")
        self.checked.append("the AWS activity log")

    def _route53(self) -> None:
        zones = self._read("route53", self.home, "list_hosted_zones", "HostedZones")
        for zone in zones or []:
            if (zone.get("Config") or {}).get("PrivateZone"):
                continue
            rows = self._read("route53", self.home, "list_resource_record_sets", "ResourceRecordSets", HostedZoneId=zone["Id"].split("/")[-1])
            if rows is None:
                continue
            records = []
            for row in rows:
                values = [str(r.get("Value", "")).rstrip(".") for r in row.get("ResourceRecords") or []]
                alias = row.get("AliasTarget")
                name = str(row.get("Name", "")).rstrip(".").replace("\\052", "*")
                if row.get("Type") != "SOA" and (values or alias):
                    records.append({"name": name, "type": "ALIAS" if alias else row["Type"], "values": values or [str(alias.get("DNSName", "")).rstrip(".")]})
            self.zones.append({"zone": zone["Name"].rstrip("."), "records": records})
        if zones:
            self.checked.append(f"{len(self.zones)} Route 53 zones")


def run() -> dict[str, Any]:
    """The audit with the account the agent is connected to. {"connected": False} when there is none."""
    from botocore.config import Config

    from app.connectors.aws import home_region, read_session

    session = read_session()
    if session is None:
        return {"connected": False}
    config = Config(connect_timeout=5, read_timeout=20, retries={"max_attempts": 3, "mode": "adaptive"}, max_pool_connections=20)
    return {"connected": True, **Audit(lambda service, region: session.client(service, region_name=region, config=config), home_region()).run()}
