"""The AWS audit, second part: networks and floods, outgoing traffic, serverless, queues, caches, access rights and
an inventory of services no check looks at. Reads only, like aws_audit.py, whose Audit object it adds to.
"""

from __future__ import annotations

import datetime as _dt
import json
from typing import Any

EVERYONE = {"0.0.0.0/0", "::/0"}
# Services whose resources a check reads (the third part of an ARN).
READ = {"ec2", "rds", "s3", "iam", "elasticloadbalancing", "guardduty", "cloudtrail", "route53", "lambda", "eks", "ecs", "ecr", "elasticache", "es", "aoss", "dynamodb", "sqs", "sns", "secretsmanager", "redshift", "elasticfilesystem", "cloudfront", "wafv2", "kms"}
# Services that hold no data of yours and open nothing by themselves.
PLAIN = {"cloudformation", "cloudwatch", "logs", "events", "resource-groups", "servicecatalog", "ssm", "autoscaling", "acm", "tag", "xray", "athena", "scheduler", "budgets", "ce"}


def _json(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    try:
        got = json.loads(value or "{}")
    except (TypeError, ValueError):
        return {}
    return got if isinstance(got, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [] if value is None else [value]


def open_statements(policy: Any) -> list[dict[str, Any]]:
    """The statements that let everybody in without any condition."""
    out = []
    for s in _list(_json(policy).get("Statement")):
        who = s.get("Principal")
        anyone = who == "*" or (isinstance(who, dict) and "*" in _list(who.get("AWS")))
        if s.get("Effect") == "Allow" and anyone and not s.get("Condition"):
            out.append(s)
    return out


def region(a: Any, r: str, groups: list[dict[str, Any]], instances: list[dict[str, Any]]) -> dict[str, int]:
    """One region. Returns how many of each part it read."""
    n: dict[str, int] = {}
    read = lambda service, op, key, **kw: a._read(service, r, op, key, **kw)  # noqa: E731

    used = {g["GroupId"] for i in instances for g in i.get("SecurityGroups") or []}
    free = [g for g in groups if g["GroupId"] in used and any(p.get("IpProtocol") == "-1" and any(x.get("CidrIp") in EVERYONE for x in p.get("IpRanges") or []) for p in g.get("IpPermissionsEgress") or [])]
    if free:
        a.add(rule="outbound-open", severity="low", area="Outside traffic", target=f"AWS {r}", title=f"Servers in {r} may connect to any address on the internet", evidence=f"Outgoing traffic is not limited in {', '.join(g.get('GroupName') or g['GroupId'] for g in free[:8])}.", risk="Malware can fetch its tools and send your data out without anything stopping it.", solution=["Look at where the servers connect today.", "Allow those destinations, and take the open outbound rule away, first on the database servers."], effect="A destination you forget stops working.")
    default = [g for g in groups if g.get("GroupName") == "default" and g["GroupId"] in used]
    if default:
        a.add(rule="default-group", severity="low", area="Network", target=f"AWS {r}", title=f"Servers in {r} use the default security group", evidence=f"{', '.join(g['GroupId'] for g in default)}. Every member reaches every port of the others.", risk="One server that is broken into reaches all the others.", solution=["Make one group per kind of server that allows only what it needs.", "Then empty the default group."])

    networks = read("ec2", "describe_vpcs", "Vpcs")
    if networks is not None:
        n["networks"] = len(networks)
        busy = {i.get("VpcId") for i in instances}
        mine = [v["VpcId"] for v in networks if v["VpcId"] in busy]
        logs = read("ec2", "describe_flow_logs", "FlowLogs") if mine else []
        dark = [v for v in mine if logs is not None and v not in {f.get("ResourceId") for f in logs}]
        if dark:
            a.add(rule="no-flow-logs", severity="medium", area="Monitoring", target=f"AWS {r}", title=f"Nobody records who connects to your network in {r}", evidence=f"No flow log is on for {', '.join(dark[:6])}.", risk="After an attack you cannot see where it came from or what was copied out.", solution=["Turn on VPC flow logs and keep them 30 days."], commands=[f"aws ec2 create-flow-logs --region {r} --resource-type VPC --resource-ids {dark[0]} --traffic-type ALL --log-destination-type s3 --log-destination arn:aws:s3:::<bucket>"], effect="It adds a storage cost that grows with the traffic.")

    functions = read("lambda", "list_functions", "Functions")
    n["functions"] = len(functions or [])
    for f in (functions or [])[:200]:
        name = f["FunctionName"]
        url = a._one("lambda", r, "get_function_url_config", ("ResourceNotFoundException",), FunctionName=name)
        if (url or {}).get("AuthType") == "NONE":
            a.add(rule="lambda-open-url", severity="medium", area="Exposure", target=name, title=f"Anyone can call the function {name}", evidence=f"Its web address asks for no sign-in ({r}).", risk="Strangers can run it as often as they like, at your cost, and use every flaw in it.", solution=["Check that the function itself asks for a login or a signature.", "If not, set the address to AWS_IAM or put a gateway in front."], sure=False)
        policy = a._one("lambda", r, "get_policy", ("ResourceNotFoundException",), FunctionName=name)
        if any("lambda:InvokeFunctionUrl" not in _list(s.get("Action")) for s in open_statements((policy or {}).get("Policy"))):
            a.add(rule="lambda-public", severity="high", area="Access", target=name, title=f"Every AWS customer can run the function {name}", evidence=f"Its policy allows everybody without a condition ({r}).", risk="Strangers can run your code with its rights.", solution=["Name the service or account that may call it, with a condition on its ARN."], commands=[f"aws lambda get-policy --region {r} --function-name {name}"])

    clusters = read("eks", "list_clusters", "clusters")
    n["clusters"] = len(clusters or [])
    for name in clusters or []:
        conf = ((a._one("eks", r, "describe_cluster", name=name) or {}).get("cluster") or {}).get("resourcesVpcConfig") or {}
        if conf.get("endpointPublicAccess") and EVERYONE & set(conf.get("publicAccessCidrs") or ["0.0.0.0/0"]):
            a.add(rule="eks-open", severity="high", area="Exposure", target=name, title=f"The Kubernetes API of {name} is open to the internet", evidence=f"Public access is on for every address ({r}).", risk="A leaked login works from anywhere.", solution=["Allow only your office, VPN and pipeline addresses."], commands=[f"aws eks update-cluster-config --region {r} --name {name} --resources-vpc-config publicAccessCidrs=<address>/32"], effect="kubectl and pipelines from other addresses stop working.")

    repos = read("ecr", "describe_repositories", "repositories")
    n["registries"] = len(repos or [])
    for repo in (repos or [])[:200]:
        policy = a._one("ecr", r, "get_repository_policy", ("RepositoryPolicyNotFoundException",), repositoryName=repo["repositoryName"])
        if open_statements((policy or {}).get("policyText")):
            a.add(rule="ecr-public", severity="critical", area="Data leak", target=repo["repositoryName"], title=f"Every AWS customer can use your images in {repo['repositoryName']}", evidence=f"The repository policy allows everybody ({r}).", risk="Images hold your source code and often passwords.", solution=["Name the accounts that may read it."], commands=[f"aws ecr get-repository-policy --region {r} --repository-name {repo['repositoryName']}"])

    caches = read("elasticache", "describe_replication_groups", "ReplicationGroups")
    n["caches"] = len(caches or [])
    for c in caches or []:
        name = c["ReplicationGroupId"]
        a.services.append({"name": name, "host": f"{name}.", "kind": "database", "source": "aws"})
        weak = [w for w, bad in (("no encryption on the way", not c.get("TransitEncryptionEnabled")), ("no password", not c.get("AuthTokenEnabled") and not c.get("UserGroupIds"))) if bad]
        if weak:
            a.add(rule="cache-weak", severity="medium", area="Communication", target=name, title=f"The cache {name} trusts everybody in the network", evidence=f"{' and '.join(weak).capitalize()} ({r}).", risk="Any machine in the network that is broken into can read the cache, sessions too.", solution=["Turn on encryption in transit, and then a password (AUTH) or users.", "Change the apps to rediss:// at the same time."], effect="Apps that connect the old way stop working.")

    domains = read("opensearch", "list_domain_names", "DomainNames")
    n["search"] = len(domains or [])
    for d in domains or []:
        state = (a._one("opensearch", r, "describe_domain", DomainName=d["DomainName"]) or {}).get("DomainStatus") or {}
        a.services.append({"name": d["DomainName"], "host": f"search-{d['DomainName']}-", "kind": "database", "source": "aws"})
        if open_statements(state.get("AccessPolicies")) and not state.get("VPCOptions") and not (state.get("AdvancedSecurityOptions") or {}).get("Enabled"):
            a.add(rule="search-public", severity="critical", area="Data leak", target=d["DomainName"], title=f"The search database {d['DomainName']} is open to the internet", evidence=f"It has a public address, a policy for everybody and no user sign-in ({r}).", risk="Anyone can read, change or delete the data.", solution=["Allow only your servers' addresses in the access policy today.", "Move it into your private network and turn on user sign-in."])

    tables = read("dynamodb", "list_tables", "TableNames")
    n["tables"] = len(tables or [])
    bare = []
    for t in (tables or [])[:100]:
        got = a._one("dynamodb", r, "describe_continuous_backups", ("TableNotFoundException",), TableName=t) or {}
        state = ((got.get("ContinuousBackupsDescription") or {}).get("PointInTimeRecoveryDescription") or {}).get("PointInTimeRecoveryStatus")
        if state == "DISABLED":
            bare.append(t)
    if bare:
        a.add(rule="table-no-backup", severity="medium", area="Backups", target=f"DynamoDB in {r}", title=f"{len(bare)} DynamoDB tables in {r} cannot be brought back", evidence=f"Point-in-time recovery is off for {', '.join(bare[:8])}.", risk="After a mistake or an attack the data is gone.", solution=["Turn on point-in-time recovery."], commands=[f"aws dynamodb update-continuous-backups --region {r} --table-name {bare[0]} --point-in-time-recovery-specification PointInTimeRecoveryEnabled=true"])

    queues, topics = read("sqs", "list_queues", "QueueUrls"), read("sns", "list_topics", "Topics")
    n["queues"] = len(queues or []) + len(topics or [])
    loose = [q.rsplit("/", 1)[-1] for q in (queues or [])[:200] if open_statements(((a._one("sqs", r, "get_queue_attributes", QueueUrl=q, AttributeNames=["Policy"]) or {}).get("Attributes") or {}).get("Policy"))]
    loose += [t["TopicArn"].rsplit(":", 1)[-1] for t in (topics or [])[:200] if open_statements(((a._one("sns", r, "get_topic_attributes", TopicArn=t["TopicArn"]) or {}).get("Attributes") or {}).get("Policy"))]
    if loose:
        a.add(rule="queue-public", severity="high", area="Data leak", target=f"Queues in {r}", title=f"Everybody may use {len(loose)} of your queues and topics", evidence=f"The policy names everyone without a condition: {', '.join(loose[:8])} ({r}).", risk="Strangers can read messages or send false ones to your apps.", solution=["Name the account or service that may use each one."])

    secrets = read("secretsmanager", "list_secrets", "SecretList")
    n["secrets"] = len(secrets or [])
    now = _dt.datetime.now(_dt.timezone.utc)
    old = [s["Name"] for s in secrets or [] if isinstance(s.get("LastChangedDate") or s.get("CreatedDate"), _dt.datetime) and (now - (s.get("LastChangedDate") or s["CreatedDate"])).days > 365]
    if old:
        a.add(rule="secret-old", severity="low", area="Access", target=f"Secrets in {r}", title=f"{len(old)} secrets in {r} are older than a year", evidence=f"{', '.join(old[:8])}. Only names and dates were read.", risk="The longer a password lives, the more people and copies know it.", solution=["Renew them one at a time, database passwords first."])

    warehouses = read("redshift", "describe_clusters", "Clusters")
    n["warehouses"] = len(warehouses or [])
    for w in warehouses or []:
        if w.get("PubliclyAccessible"):
            a.add(rule="redshift-public", severity="high", area="Exposure", target=w["ClusterIdentifier"], title=f"The data warehouse {w['ClusterIdentifier']} has a public address", evidence=f"Publicly accessible is on ({r}).", risk="One wrong firewall rule puts all your data on the internet.", solution=["Turn public access off and connect over the private network."], commands=[f"aws redshift modify-cluster --region {r} --cluster-identifier {w['ClusterIdentifier']} --no-publicly-accessible"], effect="Anything that connects from outside AWS is cut off.")
    drives = read("efs", "describe_file_systems", "FileSystems")
    n["drives"] = len(drives or [])
    plain = [d["FileSystemId"] for d in drives or [] if not d.get("Encrypted")]
    if plain:
        a.add(rule="efs-plain", severity="low", area="Configuration", target=f"EFS in {r}", title=f"{len(plain)} shared drives in {r} are not encrypted", evidence=", ".join(plain[:8]), risk="A copied backup can be read by whoever gets it.", solution=["Copy the files to a new encrypted drive."])

    tagged = read("resourcegroupstaggingapi", "get_resources", "ResourceTagMappingList")
    for row in tagged or []:
        part = str(row.get("ResourceARN", "")).split(":")
        if len(part) > 2:
            a.inventory[part[2]] = a.inventory.get(part[2], 0) + 1
    return n


def account(a: Any, balancers: int, public: int) -> None:
    """What belongs to the whole account: access rights, floods, the CDN."""
    fronts = a._one("cloudfront", a.home, "list_distributions")
    items = ((fronts or {}).get("DistributionList") or {}).get("Items") or []
    walls = a._one("wafv2", a.home, "list_web_acls", Scope="REGIONAL")
    http = [d["Id"] for d in items if (d.get("DefaultCacheBehavior") or {}).get("ViewerProtocolPolicy") == "allow-all"]
    if http:
        a.add(rule="cdn-http", severity="medium", area="Configuration", target="CloudFront", title=f"{len(http)} CloudFront sites answer over plain HTTP", evidence=", ".join(http[:8]), risk="Passwords and sessions can be read on the way.", solution=["Set the viewer protocol policy to redirect-to-https."])
    if (public or balancers) and walls is not None and fronts is not None and not walls.get("WebACLs") and not any(d.get("WebACLId") for d in items):
        a.add(rule="no-waf", severity="medium", area="DDoS", target="AWS websites", title="No web firewall stands in front of your websites in AWS", evidence=f"{public} servers and {balancers} load balancers, and no AWS WAF in {a.home} or on CloudFront. A proxy outside AWS, such as Cloudflare, is not visible from here.", risk="Password guessing, attack requests and floods reach the apps unfiltered. AWS's free Shield only stops floods of the network itself.", solution=["Put CloudFront with AWS WAF, or Cloudflare, in front of the public sites.", "Then allow ports 80 and 443 only from that service."], sure=False)
    a.cover("CloudFront, web firewalls and flood protection", None if fronts is None or walls is None else len(items) + len(walls.get("WebACLs") or []))

    roles = a._read("iam", a.home, "list_roles", "Roles")
    me = str((a._one("sts", a.home, "get_caller_identity") or {}).get("Account") or "")
    strangers, everyone = [], []
    for role in roles or []:
        trust = _json(role.get("AssumeRolePolicyDocument"))
        if open_statements(trust):
            everyone.append(role["RoleName"])
        for s in _list(trust.get("Statement")):
            who = s.get("Principal")
            for arn in _list(who.get("AWS")) if isinstance(who, dict) else []:
                owner = str(arn).split(":")[4] if str(arn).startswith("arn:") else str(arn)
                if owner.isdigit() and me and owner != me and "ExternalId" not in json.dumps(s.get("Condition") or {}):
                    strangers.append(f"{role['RoleName']} by account {owner}")
    if everyone:
        a.add(rule="role-everyone", severity="critical", area="Access", target="AWS roles", title=f"Every AWS customer can take over {len(everyone)} of your roles", evidence=f"The trust policy names everybody: {', '.join(everyone[:8])}.", risk="A stranger gets the rights of the role without a password.", solution=["Name the exact account and role that may use it."])
    if strangers:
        a.add(rule="role-foreign", severity="medium", area="Access", target="AWS roles", title="Other AWS accounts can use roles in yours", evidence=f"{', '.join(sorted(set(strangers))[:8])}, without an external id.", risk="If that account is broken into, so is yours.", solution=["Check that you know each account.", "Ask for an external id in the trust policy, and delete roles nobody uses."], sure=False)
    full = a._one("iam", a.home, "list_entities_for_policy", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    if full is not None:
        users = [u["UserName"] for u in full.get("PolicyUsers") or []] + [f"group {g['GroupName']}" for g in full.get("PolicyGroups") or []]
        robots = [r["RoleName"] for r in full.get("PolicyRoles") or []]
        if len(users) + len(robots) > 3:
            a.add(rule="many-admins", severity="medium", area="Access", target="AWS administrators", title=f"{len(users) + len(robots)} users, groups and roles are full AWS administrators", evidence=f"AdministratorAccess: {', '.join((users + robots)[:12])}.", risk="Each one is enough to take or delete everything.", solution=["Keep two people as administrators, with a second sign-in factor.", "Give apps and pipelines only the services they use."])
    own = a._read("iam", a.home, "list_policies", "Policies", Scope="Local", OnlyAttached=True)
    star = []
    for p in (own or [])[:200]:
        doc = ((a._one("iam", a.home, "get_policy_version", PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"]) or {}).get("PolicyVersion") or {}).get("Document")
        if any(s.get("Effect") == "Allow" and "*" in _list(s.get("Action")) and "*" in _list(s.get("Resource")) for s in _list(_json(doc).get("Statement"))):
            star.append(p["PolicyName"])
    if star:
        a.add(rule="policy-star", severity="medium", area="Access", target="AWS policies", title=f"{len(star)} of your own policies allow everything", evidence=", ".join(star[:8]), risk="The name hides that it is the same as AdministratorAccess.", solution=["List only the actions and resources that are needed."])
    a.cover("Access rights (IAM): users, keys, roles and policies", None if roles is None or own is None else len(roles) + len(own))
    other = {k: v for k, v in a.inventory.items() if k not in READ and k not in PLAIN}
    if a.inventory:
        a.coverage.append({"part": "Other AWS services with tagged resources", "count": sum(other.values()), "state": "partly" if other else "checked", "note": f"No check for {', '.join(f'{k} ({v})' for k, v in sorted(other.items(), key=lambda x: -x[1])[:12])}" if other else "AWS only lists resources that have or had a tag"})
