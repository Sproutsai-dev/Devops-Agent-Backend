"""AWS, like Azure: any service can be read; a change runs only from a plan an admin approved.

Credentials are never read from a file here. boto3 takes them, in order, from:
  1. AWS_OPS_PROFILE (or AWS_PROFILE): a named profile the AWS CLI already set up on this machine;
  2. Azure Key Vault secrets named by AWS_ACCESS_KEY_SECRET_NAME and AWS_SECRET_KEY_SECRET_NAME
     (defaults AWS-ACCESS-KEY-ID and AWS-SECRET-ACCESS-KEY; Key Vault ignores upper and lower case), read the same way as the Mongo password;
  3. AWS_OPS_ACCESS_KEY_ID / AWS_OPS_SECRET_ACCESS_KEY: the agent's own user, separate from Bedrock's keys;
  4. the standard AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY variables in the backend's environment (.env),
     unless AWS_OPS_USE_ENV=off (for a machine where those keys are meant for Bedrock only).

Read-only credentials (recommended): a separate IAM user with the AWS managed ViewOnlyAccess policy. When set, every
read (tier T0, including the loop's investigations and the account scan) uses it, and the ops keys above are used
only for an approved change. Taken, in order, from:
  1. AWS_READONLY_PROFILE: a named AWS CLI profile;
  2. Key Vault secrets named by AWS_READONLY_KEY_SECRET_NAME / AWS_READONLY_SECRET_SECRET_NAME
     (defaults "aws-readonly-access-key-id" and "aws-readonly-secret-access-key");
  3. AWS_READONLY_ACCESS_KEY_ID / AWS_READONLY_SECRET_ACCESS_KEY in the backend's environment.
Without them, reads fall back to the ops credentials (today's behaviour).

Regions: AWS has no global region. Global services (IAM, Route 53, CloudFront, Organizations, Cost Explorer) are
called in us-east-1; every other service needs a region, and region "all" runs a read in every enabled region
(see aws_scan). AWS_REGION, when set, is only the home endpoint (the region list, and calls whose region is unknown).
An account connected with the AWS sign-in in Settings (IAM Identity Center) comes before all of these, for reads and for
changes, with the role picked there. When that sign-in has ended, the keys above take over only if they belong to the
same AWS account, so nothing ever runs in another account than the one shown.

When none is there, AWS shows as not connected and the agent says so.

Tiers are set here, never by the model:
  T0  list_*, describe_*, get_*, head_*, lookup_*, search_* (except the secret reads below)
  T1  every other call (create, put, update, change, start, stop, send, ...)
  T2  delete_*, terminate_*, stop_*, release_*, remove_*, deregister_*, purge_*, detach_*, revoke_*, disable_*,
      and every IAM change
  T3  refused: reading secret values (Secrets Manager values, decrypted SSM parameters, KMS decrypt,
      temporary credentials, ECR login tokens) and IAM credential changes.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from typing import Any, Optional

logger = logging.getLogger(__name__)

_READ = re.compile(r"^(list|describe|get|head|lookup|search|test_dns_answer|estimate|check|batch_get|batch_describe|simulate)(_|$)", re.I)
# Reads by name that do not start with a read verb: CloudWatch Logs queries (they start and read a query, they change nothing).
_READ_EXTRA = {("logs", "filter_log_events"), ("logs", "start_query"), ("logs", "stop_query"), ("cloudtrail", "lookup_events")}
_DESTROY = re.compile(r"^(delete|batch_delete|terminate|remove|deregister|purge|detach|revoke|disable|cancel|abort|empty|release|stop|reboot|schedule_key_deletion)(_|$)", re.I)
_REFUSED = {
    ("secretsmanager", "get_secret_value"),
    ("secretsmanager", "batch_get_secret_value"),
    ("kms", "decrypt"),
    ("kms", "generate_data_key"),
    ("sts", "get_session_token"),
    ("sts", "assume_role"),
    ("sts", "get_federation_token"),
    ("ecr", "get_authorization_token"),
    ("iam", "create_access_key"),
    ("iam", "update_access_key"),
    ("iam", "create_login_profile"),
    ("iam", "update_login_profile"),
    ("lambda", "get_function_configuration"),
    ("ec2", "get_password_data"),
    ("rds", "generate_db_auth_token"),
    ("redshift", "get_cluster_credentials"),
    ("codeartifact", "get_authorization_token"),
    ("sso", "get_role_credentials"),
    ("cognito-identity", "get_credentials_for_identity"),
    ("lightsail", "download_default_key_pair"),
    ("lightsail", "get_instance_access_details"),
    ("lightsail", "get_relational_database_master_user_password"),
    ("redshift-serverless", "get_credentials"),
    ("ecr-public", "get_authorization_token"),
    ("eks", "get_token"),
}
# Reads whose answer can carry secrets or file contents: they run only after approval, like a change.
_SENSITIVE_READS = {
    ("s3", "get_object"), ("s3", "select_object_content"), ("ssm", "get_parameter"), ("ssm", "get_parameters"), ("ssm", "get_parameters_by_path"),
    ("ssm", "get_parameter_history"), ("lambda", "get_function"), ("dynamodb", "get_item"), ("dynamodb", "batch_get_item"), ("dynamodb", "query"),
    ("dynamodb", "scan"), ("dynamodb", "execute_statement"), ("kinesis", "get_records"), ("ec2", "get_console_output"), ("ecr", "get_download_url_for_layer"),
    ("sqs", "receive_message"), ("athena", "get_query_results"), ("codecommit", "get_file"), ("codecommit", "get_blob"), ("glue", "get_connection"), ("glue", "get_connections"),
    ("amplify", "get_app"), ("amplify", "list_apps"),
}

_SERVICE = re.compile(r"^[a-z0-9-]{2,40}$")
_OPERATION = re.compile(r"^[a-z][a-z0-9_]{2,80}$")


def tier(service: str, operation: str, params: Optional[dict[str, Any]] = None) -> tuple[str, str]:
    """(tier, reason) for one AWS call."""
    svc, op = (service or "").strip().lower(), _snake(operation)
    if not _SERVICE.match(svc) or not _OPERATION.match(op):
        return "T3", "not a valid AWS service or operation name"
    if (svc, op) in _REFUSED or (svc == "sts" and op.startswith("assume_role")):
        return "T3", f"{svc}.{op} would expose a secret or a credential; it is never run"
    if (svc, op) in _SENSITIVE_READS:
        if svc == "ssm" and not (params or {}).get("WithDecryption"):
            return "T0", "AWS read"
        return "T1", f"{svc}.{op} returns stored contents; it runs after approval"
    if svc == "apigateway" and any(v for k, v in (params or {}).items() if k.lower() in {"includevalue", "includevalues"}):
        return "T3", f"{svc}.{op} with the key values would expose a secret; it is never run"
    if svc == "ec2" and op == "describe_instance_attribute" and str((params or {}).get("Attribute")) == "userData":
        return "T1", f"{svc}.{op} returns the start-up script, which can hold passwords; it runs after approval"
    if _READ.match(op) or (svc, op) in _READ_EXTRA:
        return "T0", "AWS read"
    if svc in {"iam", "organizations", "sso-admin"}:
        return "T2", "access change"
    if _DESTROY.match(op):
        return "T2", "AWS delete-family call"
    return "T1", "AWS change"


def _snake(name: str) -> str:
    """ListBuckets, list-buckets and list_buckets all become list_buckets."""
    text = (name or "").strip().replace("-", "_")
    text = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", text)
    return text.lower()


# Credentials ----------------------------------------------------------------------------------------------


_session_lock = threading.Lock()
_cached: dict[str, Any] = {"at": 0.0, "session": None, "source": "", "error": ""}


def _vault(name: str) -> str:
    try:
        from app.secrets.vault import get_cred_from_voult

        return (get_cred_from_voult(name) or "").strip()
    except Exception as exc:  # Key Vault unreachable or the secret missing: AWS is just not connected
        logger.info("aws vault secret unavailable name=%s error=%s", name, type(exc).__name__)
        return ""


def session(force: bool = False):
    """A boto3 session, or None when no credentials are set up. Cached for 10 minutes."""
    if os.environ.get("MOCK_CONNECTORS", "").lower() == "true" and not os.environ.get("AWS_ALLOW_IN_TESTS"):
        return None
    with _session_lock:
        if not force and _cached["session"] is not None and time.time() - _cached["at"] < 600:
            return _cached["session"]
        try:
            import boto3
        except Exception:
            _cached.update(session=None, error="boto3 is not installed", at=time.time())
            return None
        region = home_region()
        from app.connect.accounts import aws_keys

        linked = aws_keys()
        if linked["state"] == "ok":
            made = boto3.Session(aws_access_key_id=linked["key"], aws_secret_access_key=linked["secret"], aws_session_token=linked["token"], region_name=region)
            _cached.update(session=made, source=f"AWS sign-in, role {linked['role']}", at=time.time(), error="")
            return made
        made = None
        source = ""
        profile = (os.environ.get("AWS_OPS_PROFILE") or os.environ.get("AWS_PROFILE") or "").strip()
        use_env = os.environ.get("AWS_OPS_USE_ENV", "").strip().lower() not in {"0", "off", "false", "no"}
        if profile:
            made, source = boto3.Session(profile_name=profile, region_name=region), f"profile {profile}"
        else:
            # Dedicated agent keys in Key Vault win over the .env keys, which may also serve Bedrock.
            key = _vault(os.environ.get("AWS_ACCESS_KEY_SECRET_NAME", "aws-access-key-id"))
            secret = _vault(os.environ.get("AWS_SECRET_KEY_SECRET_NAME", "aws-secret-access-key"))
            ops_key, ops_secret = os.environ.get("AWS_OPS_ACCESS_KEY_ID", "").strip(), os.environ.get("AWS_OPS_SECRET_ACCESS_KEY", "").strip()
            if key and secret:
                made, source = boto3.Session(aws_access_key_id=key, aws_secret_access_key=secret, region_name=region), "Key Vault"
            elif ops_key and ops_secret:
                # The agent's own user, kept apart from the Bedrock keys in AWS_ACCESS_KEY_ID.
                made, source = boto3.Session(aws_access_key_id=ops_key, aws_secret_access_key=ops_secret, region_name=region), "backend environment (AWS_OPS_ACCESS_KEY_ID)"
            elif use_env and os.environ.get("AWS_ACCESS_KEY_ID") and os.environ.get("AWS_SECRET_ACCESS_KEY"):
                # boto3 reads the keys from the environment itself; they are never copied here.
                made, source = boto3.Session(region_name=region), "backend environment (AWS_ACCESS_KEY_ID)"
        error = "" if made else "no AWS credentials are set up"
        if linked["state"] == "down":
            if made and _account_of(made) != linked["account_id"]:
                made = None
            error = linked["error"]
            source = f"{source}. {error}" if made else ""
        _cached.update(session=made, source=source, at=time.time(), error=error)
        return made


def _account_of(made: Any) -> str:
    try:
        return str(made.client("sts").get_caller_identity().get("Account") or "")
    except Exception:
        return ""


_ro_cached: dict[str, Any] = {"at": 0.0, "session": None, "source": "", "error": ""}


def readonly_session(force: bool = False):
    """The read-only identity (ViewOnlyAccess), or None when it is not set up. Cached for 10 minutes."""
    if os.environ.get("MOCK_CONNECTORS", "").lower() == "true" and not os.environ.get("AWS_ALLOW_IN_TESTS"):
        return None
    with _session_lock:
        if not force and _ro_cached["session"] is not None and time.time() - _ro_cached["at"] < 600:
            return _ro_cached["session"]
        if not force and _ro_cached["session"] is None and _ro_cached["at"] and time.time() - _ro_cached["at"] < 60:
            return None
        try:
            import boto3
        except Exception:
            _ro_cached.update(session=None, error="boto3 is not installed", at=time.time())
            return None
        region = home_region()
        made, source = None, ""
        profile = (os.environ.get("AWS_READONLY_PROFILE") or "").strip()
        if profile:
            made, source = boto3.Session(profile_name=profile, region_name=region), f"profile {profile}"
        else:
            key = _vault(os.environ.get("AWS_READONLY_KEY_SECRET_NAME", "aws-readonly-access-key-id")) if os.environ.get("AWS_READONLY_FROM_VAULT", "on").lower() not in {"0", "off", "false", "no"} else ""
            secret = _vault(os.environ.get("AWS_READONLY_SECRET_SECRET_NAME", "aws-readonly-secret-access-key")) if key else ""
            env_key, env_secret = os.environ.get("AWS_READONLY_ACCESS_KEY_ID", "").strip(), os.environ.get("AWS_READONLY_SECRET_ACCESS_KEY", "").strip()
            if key and secret:
                made, source = boto3.Session(aws_access_key_id=key, aws_secret_access_key=secret, region_name=region), "Key Vault (read-only user)"
            elif env_key and env_secret:
                made, source = boto3.Session(aws_access_key_id=env_key, aws_secret_access_key=env_secret, region_name=region), "backend environment (AWS_READONLY_ACCESS_KEY_ID)"
        _ro_cached.update(session=made, source=source, at=time.time(), error="" if made else "no read-only AWS credentials are set up")
        return made


def read_session():
    """The account connected in Settings, else the read-only identity when there is one, else the ops identity."""
    from app.connect.accounts import aws_linked

    if aws_linked():
        return session()
    return readonly_session() or session()


def home_region() -> str:
    """Only the endpoint for account-wide calls; resources are found in every enabled region."""
    return (os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1").strip()


def region_for(service: str, region: str = "") -> str:
    """Global services always use us-east-1; a regional call uses the region it names, else the home endpoint."""
    from app.connectors.aws_scan import GLOBAL_SERVICES

    if (service or "").lower() in GLOBAL_SERVICES:
        return "us-east-1"
    return (region or "").strip() or home_region()


def readonly_status() -> dict[str, Any]:
    """The read-only identity: set up or not, as whom, and whether it can read beyond S3."""
    sess = readonly_session(force=True)
    if sess is None:
        return {"configured": False, "error": _ro_cached.get("error") or "no read-only AWS credentials are set up", "needed": READONLY_SETUP}
    try:
        who = sess.client("sts").get_caller_identity()
    except Exception as exc:
        return {"configured": True, "connected": False, "error": f"AWS refused the read-only sign-in ({type(exc).__name__})", "source": _ro_cached.get("source", "")}
    arn = str(who.get("Arn") or "")
    probes = {}
    for service, op, params in (("ec2", "describe_regions", {}), ("iam", "list_account_aliases", {}), ("cloudwatch", "list_metrics", {"RecentlyActive": "PT3H"}), ("logs", "describe_log_groups", {"limit": 1}), ("s3", "list_buckets", {})):
        try:
            getattr(sess.client(service, region_name=region_for(service)), op)(**params)
            probes[f"{service}.{op}"] = "ok"
        except Exception as exc:
            probes[f"{service}.{op}"] = type(exc).__name__
    return {
        "configured": True,
        "connected": True,
        "identity": "root account" if arn.endswith(":root") else arn.split("/")[-1],
        "root": arn.endswith(":root"),
        "source": _ro_cached.get("source", ""),
        "probes": probes,
        "beyond_s3": any(v == "ok" for k, v in probes.items() if not k.startswith("s3.")),
    }


READONLY_SETUP = (
    "Create a separate IAM user (for example sprouts-ops-readonly) with the AWS managed policy ViewOnlyAccess "
    "(arn:aws:iam::aws:policy/job-function/ViewOnlyAccess), plus the read additions in AWS-READONLY-POLICY.json, "
    "create an access key for it, and give it to the backend as AWS_READONLY_PROFILE, as the Key Vault secrets "
    "aws-readonly-access-key-id / aws-readonly-secret-access-key, or as AWS_READONLY_ACCESS_KEY_ID / "
    "AWS_READONLY_SECRET_ACCESS_KEY. Do not reuse the keys that run Claude (Bedrock)."
)


def status(scan: bool = False) -> dict[str, Any]:
    """Connected or not, and as whom (account id masked). Never returns a key. scan=True adds the read-only
    permission matrix and resource counts across every enabled region."""
    sess = session(force=True)
    if sess is None:
        from app.connect.accounts import aws_linked

        ro = None if aws_linked() else readonly_session(force=True)
        if ro is not None:
            # Only the read-only identity: every read works, every change is refused until ops keys exist.
            return {"connected": True, "reads_only": True, "source": _ro_cached.get("source", ""), "read_only": readonly_status(), "region": "all enabled regions", "note": "Only read-only credentials are set up, so AWS changes cannot run."}
        return {"connected": False, "error": _cached.get("error") or "no AWS credentials are set up", "source": "", "read_only": {"configured": False, "needed": READONLY_SETUP}}
    try:
        who = sess.client("sts").get_caller_identity()
    except Exception as exc:
        return {"connected": False, "error": f"AWS refused the sign-in ({type(exc).__name__})", "source": _cached.get("source", "")}
    account = str(who.get("Account") or "")
    arn = str(who.get("Arn") or "")
    out: dict[str, Any] = {
        "connected": True,
        "account": f"••••{account[-4:]}" if account else "",
        "identity": "root account" if arn.endswith(":root") else arn.split("/")[-1],
        "root": arn.endswith(":root"),
        "region": "all enabled regions",
        "source": _cached.get("source", ""),
    }
    out["read_only"] = readonly_status()
    if scan:
        from app.connectors.aws_scan import cached_scan

        body = cached_scan(read_session() or sess, max_age=0, with_cost=True) or {}
        out["regions"] = body.get("regions") or []
        out["region_error"] = body.get("region_error") or ""
        out["matrix"] = body.get("matrix") or []
        out["cost"] = {k: v for k, v in (body.get("cost") or {}).items() if k != "code" or v}
        out["scan_seconds"] = body.get("seconds")
    return out


# Calls ------------------------------------------------------------------------------------------------


_HOLDS_VALUES = {"variables", "environmentvariables"}
_NAMED_VALUES = {"environment", "environmentvariables", "secrets"}
_SECRET_FIELD = {"userdata", "masteruserpassword", "secretstring", "authtoken", "privatekey", "keymaterial"}
_HIDDEN = "(hidden)"


def without_values(value: Any, key: str = "") -> Any:
    """The answer with the values of environment variables and secrets replaced. Their names stay."""
    name = key.lower()
    if isinstance(value, dict):
        if name in _HOLDS_VALUES:
            return {k: _HIDDEN for k in value}
        if name in _NAMED_VALUES and "value" in {k.lower() for k in value}:
            return {k: _HIDDEN if k.lower() == "value" else v for k, v in value.items()}
        return {k: without_values(v, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [without_values(v, key) for v in value]
    return _HIDDEN if name in _SECRET_FIELD and value else value


def _jsonable(value: Any, limit: int = 12000) -> Any:
    text = json.dumps(value, default=str)
    if len(text) <= limit:
        return json.loads(text)
    return {"truncated": True, "text": text[:limit]}


def call(service: str, operation: str, params: Optional[dict[str, Any]] = None, region: str = "", client_factory=None, read_only: bool = False) -> dict[str, Any]:
    """Run one AWS API call. The caller has already checked the tier and the approval.

    Reads use the read-only identity when one is set up; a change always uses the ops identity. read_only=True
    (the agent loop) refuses anything that is not a read."""
    level, why = tier(service, operation, params)
    if level == "T3":
        return {"ok": False, "summary": f"Not run: {why}."}
    if read_only and level != "T0":
        return {"ok": False, "summary": f"Not run: {service}.{_snake(operation)} is not a read ({why})."}
    if client_factory is None:
        sess = read_session() if level == "T0" else session()
        if sess is None:
            if "sign-in" in str(_cached.get("error") or ""):
                return {"ok": False, "summary": f"{_cached['error']}."}
            if level != "T0" and readonly_session() is not None:
                return {"ok": False, "summary": "Only read-only AWS credentials are set up, so this change cannot run. Add the ops credentials (AWS_OPS_PROFILE) for approved changes."}
            return {"ok": False, "summary": "AWS is not connected. Set an AWS profile or the Key Vault secret names in Settings, Sources, AWS."}
        if (region or "").strip().lower() in {"all", "*"}:
            return _call_all_regions(sess, service, operation, params, level)
        client_factory = lambda name: sess.client(name, region_name=region_for(name, region))  # noqa: E731
    op = _snake(operation)
    try:
        client = client_factory(service.lower())
        method = getattr(client, op)
    except Exception as exc:
        return {"ok": False, "summary": f"{service}.{op} is not an AWS call ({type(exc).__name__})."}
    try:
        result = method(**(params or {}))
    except Exception as exc:
        msg = str(exc).splitlines()[0][:300]
        return {"ok": False, "summary": f"AWS {service}.{op} failed: {msg}"}
    if isinstance(result, dict):
        result.pop("ResponseMetadata", None)
    return {"ok": True, "summary": f"AWS {service}.{op} answered.", "data": _jsonable(without_values(result))}


def _call_all_regions(sess: Any, service: str, operation: str, params: Optional[dict[str, Any]], level: str) -> dict[str, Any]:
    """A read in every enabled region at once. Changes always name one region."""
    from concurrent.futures import ThreadPoolExecutor

    from app.connectors.aws_scan import GLOBAL_SERVICES, cached_scan

    if level != "T0":
        return {"ok": False, "summary": f"Not run: {service}.{_snake(operation)} changes something, so it must name one region, not all."}
    if service.lower() in GLOBAL_SERVICES:
        return call(service, operation, params, "us-east-1")
    regions = (cached_scan(sess) or {}).get("regions") or [home_region()]
    lock = threading.Lock()

    def one(region: str):
        with lock:
            client = sess.client(service.lower(), region_name=region)
        return region, call(service, operation, params, region, client_factory=lambda _name: client)

    with ThreadPoolExecutor(max_workers=12) as pool:
        answers = dict(pool.map(one, regions))
    data = {r: a.get("data") for r, a in answers.items() if a.get("ok")}
    failed = {r: a.get("summary") for r, a in answers.items() if not a.get("ok")}
    summary = f"AWS {service}.{_snake(operation)} answered in {len(data)} of {len(regions)} regions."
    if failed:
        summary += f" Not answered in: {', '.join(sorted(failed))}."
    return {"ok": bool(data), "summary": summary, "data": _jsonable({"by_region": data, "failed": failed}, 30000)}


# Route 53 -----------------------------------------------------------------------------------------------

_DOMAIN = re.compile(r"^(?=.{1,253}$)(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$", re.I)
_RTYPES = {"A", "AAAA", "CNAME", "TXT", "MX"}


def find_zone(name: str, zones: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Hosted zones the record name can live in, the longest suffix first."""
    fqdn = name.rstrip(".").lower() + "."
    fits = [z for z in zones if fqdn == z["Name"].lower() or fqdn.endswith("." + z["Name"].lower())]
    return sorted(fits, key=lambda z: len(z["Name"]), reverse=True)


def route53_record(action: str, zone: str, name: str, rtype: str, value: str, ttl: int = 300, client=None) -> dict[str, Any]:
    """UPSERT or DELETE one record. zone is a hosted zone id or name; empty finds it from the record name."""
    action = (action or "upsert").upper()
    rtype = (rtype or "A").upper()
    if action not in {"UPSERT", "DELETE", "CREATE"}:
        return {"ok": False, "summary": f"Route 53 action {action} is not supported."}
    if not _DOMAIN.match(name or "") or rtype not in _RTYPES or not (value or "").strip():
        return {"ok": False, "summary": "The record needs a valid DNS name, a type (A, AAAA, CNAME, TXT, MX) and a value."}
    if client is None:
        sess = session()
        if sess is None:
            return {"ok": False, "summary": "AWS is not connected, so no DNS record was changed."}
        client = sess.client("route53")
    zones = client.list_hosted_zones().get("HostedZones", [])
    if zone:
        picked = [z for z in zones if z["Id"].split("/")[-1] == zone.split("/")[-1] or z["Name"].rstrip(".").lower() == zone.rstrip(".").lower()]
    else:
        picked = find_zone(name, zones)[:1]
    if not picked:
        return {"ok": False, "summary": f"No hosted zone in this AWS account fits {name}. Zones: {', '.join(z['Name'] for z in zones) or 'none'}."}
    zone_id = picked[0]["Id"].split("/")[-1]
    values = [v.strip() for v in value.split(",") if v.strip()]
    batch = {
        "Comment": "Sprouts ops console (approved plan)",
        "Changes": [{"Action": action, "ResourceRecordSet": {"Name": name.rstrip(".") + ".", "Type": rtype, "TTL": int(ttl or 300), "ResourceRecords": [{"Value": v} for v in values]}}],
    }
    try:
        res = client.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=batch)
    except Exception as exc:
        return {"ok": False, "summary": f"Route 53 refused the change: {str(exc).splitlines()[0][:300]}"}
    change = (res or {}).get("ChangeInfo", {})
    rollback = f"route53 DELETE {name} {rtype} {value}" if action != "DELETE" else f"route53 UPSERT {name} {rtype} {value}"
    return {
        "ok": True,
        "summary": f"Route 53 {action} {name} {rtype} {', '.join(values)} in zone {picked[0]['Name']} ({change.get('Status', 'PENDING')}). Undo: {rollback}.",
        "data": {"zone_id": zone_id, "change_id": change.get("Id", ""), "status": change.get("Status", "")},
    }


# What the planner sees ----------------------------------------------------------------------------------

_inventory: dict[str, Any] = {"at": 0.0, "body": None}


def inventory(max_age: float = 900.0) -> Optional[dict[str, Any]]:
    """What the account holds, from every enabled region, for the snapshot. None when AWS is not connected."""
    if _inventory["body"] is not None and time.time() - _inventory["at"] < max_age:
        return _inventory["body"]
    sess = read_session()
    if sess is None:
        return None
    from app.connectors.aws_scan import cached_scan, items

    scan = cached_scan(sess, max_age=max_age) or {}
    zones = items(scan, "route53.list_hosted_zones")
    body: dict[str, Any] = {
        "regions": scan.get("regions") or [],
        "zones": [z["name"] for z in zones][:60],
        "zone_ids": {z["name"]: z["id"] for z in zones},
        "instances": items(scan, "ec2.describe_instances")[:80],
        "buckets": [b["name"] for b in items(scan, "s3.list_buckets")][:100],
        "bucket_regions": {b["name"]: b.get("region", "") for b in items(scan, "s3.list_buckets")[:300]},
        "zone_list": zones,
        "ses_list": items(scan, "ses.list_identities")[:60],
        "ses_identities": [f"{i['name']} ({i['region']})" for i in items(scan, "ses.list_identities")][:40],
        "counts": {row["call"]: {"total": row["count"], "where": row["where"]} for row in scan.get("matrix") or [] if row.get("count")},
        "denied": [row["call"] for row in scan.get("matrix") or [] if row.get("access") in {"denied", "partly denied"}],
        "other": {call: items(scan, call)[:25] for call in ("rds.describe_db_instances", "lambda.list_functions", "elbv2.describe_load_balancers", "eks.list_clusters", "ecs.list_clusters", "cloudfront.list_distributions", "dynamodb.list_tables", "sqs.list_queues", "sns.list_topics", "elasticache.describe_cache_clusters") if items(scan, call)},
    }
    _inventory.update(at=time.time(), body=body)
    return body


def set_inventory(body: Optional[dict[str, Any]]) -> None:
    """Tests: pin what AWS shows the planner."""
    _inventory.update(at=time.time() + 10**6 if body is not None else 0.0, body=body)


# Undo, waiting and pre-checks ---------------------------------------------------------------------------
# Each entry: (service, operation) -> (reversibility, undo operation, how to build its params, what an abort waits for).
# "{{out:Path}}" is filled from what the approved call returned (kept on the run gate), e.g. the new instance ids.

_UNDO: dict[tuple[str, str], tuple[str, str, dict[str, str], str]] = {
    ("s3", "create_bucket"): ("reversible", "delete_bucket", {"Bucket": "Bucket"}, ""),
    ("s3", "put_object"): ("reversible", "delete_object", {"Bucket": "Bucket", "Key": "Key"}, ""),
    ("s3", "put_bucket_tagging"): ("reversible", "delete_bucket_tagging", {"Bucket": "Bucket"}, ""),
    ("ses", "verify_email_identity"): ("reversible", "delete_identity", {"Identity": "EmailAddress"}, ""),
    ("ses", "verify_domain_identity"): ("reversible", "delete_identity", {"Identity": "Domain"}, ""),
    ("ses", "create_template"): ("reversible", "delete_template", {"TemplateName": "Template.TemplateName"}, ""),
    ("sesv2", "create_email_identity"): ("reversible", "delete_email_identity", {"EmailIdentity": "EmailIdentity"}, ""),
    ("ec2", "run_instances"): ("async", "terminate_instances", {"InstanceIds": "{{out:Instances[].InstanceId}}"}, "EC2 to finish starting the new instance"),
    ("ec2", "start_instances"): ("async", "stop_instances", {"InstanceIds": "InstanceIds"}, "EC2 to finish starting the instance"),
    ("ec2", "stop_instances"): ("async", "start_instances", {"InstanceIds": "InstanceIds"}, "EC2 to finish stopping the instance"),
    ("ec2", "create_security_group"): ("reversible", "delete_security_group", {"GroupId": "{{out:GroupId}}"}, ""),
    ("ec2", "allocate_address"): ("reversible", "release_address", {"AllocationId": "{{out:AllocationId}}"}, ""),
    ("ec2", "create_tags"): ("reversible", "delete_tags", {"Resources": "Resources", "Tags": "Tags"}, ""),
    ("ec2", "create_snapshot"): ("async", "delete_snapshot", {"SnapshotId": "{{out:SnapshotId}}"}, "EC2 to finish the snapshot"),
    ("ec2", "create_volume"): ("async", "delete_volume", {"VolumeId": "{{out:VolumeId}}"}, "EC2 to finish creating the volume"),
    ("sns", "create_topic"): ("reversible", "delete_topic", {"TopicArn": "{{out:TopicArn}}"}, ""),
    ("sqs", "create_queue"): ("reversible", "delete_queue", {"QueueUrl": "{{out:QueueUrl}}"}, ""),
    ("logs", "create_log_group"): ("reversible", "delete_log_group", {"logGroupName": "logGroupName"}, ""),
    ("cloudwatch", "put_metric_alarm"): ("reversible", "delete_alarms", {"AlarmNames": "[AlarmName]"}, ""),
    ("ecr", "create_repository"): ("reversible", "delete_repository", {"repositoryName": "repositoryName"}, ""),
    ("acm", "request_certificate"): ("async", "delete_certificate", {"CertificateArn": "{{out:CertificateArn}}"}, "ACM to finish the certificate request"),
    ("rds", "create_db_instance"): ("async", "delete_db_instance", {"DBInstanceIdentifier": "DBInstanceIdentifier", "SkipFinalSnapshot": "=true"}, "RDS to finish creating the database"),
}
# What an abort polls until the provider is done: (service, operation) -> (describe call, params, done when).
_WAIT = {
    ("ec2", "run_instances"): ("instance_running", {"InstanceIds": "{{out:Instances[].InstanceId}}"}),
    ("ec2", "start_instances"): ("instance_running", {"InstanceIds": "InstanceIds"}),
    ("ec2", "stop_instances"): ("instance_stopped", {"InstanceIds": "InstanceIds"}),
    ("ec2", "create_snapshot"): ("snapshot_completed", {"SnapshotIds": "[{{out:SnapshotId}}]"}),
    ("ec2", "create_volume"): ("volume_available", {"VolumeIds": "[{{out:VolumeId}}]"}),
    ("rds", "create_db_instance"): ("db_instance_available", {"DBInstanceIdentifier": "DBInstanceIdentifier"}),
}
# Done-waiters after the undo, so "aborted" is only said once the thing is gone.
_GONE = {
    ("ec2", "run_instances"): ("instance_terminated", {"InstanceIds": "{{out:Instances[].InstanceId}}"}),
    ("rds", "create_db_instance"): ("db_instance_deleted", {"DBInstanceIdentifier": "DBInstanceIdentifier"}),
}


def _dig(value: Any, path: str) -> Any:
    """A tiny path reader: "Instances[].InstanceId", "GroupId", "Template.TemplateName"."""
    parts = path.split(".")
    current: Any = value
    for part in parts:
        if part.endswith("[]"):
            key = part[:-2]
            items = (current or {}).get(key) if isinstance(current, dict) else None
            current = list(items or [])
            continue
        if isinstance(current, list):
            current = [item.get(part) for item in current if isinstance(item, dict)]
        elif isinstance(current, dict):
            current = current.get(part)
        else:
            return None
    return current


def _fill(template: dict[str, str], params: dict[str, Any], out: Optional[dict[str, Any]]) -> dict[str, Any]:
    filled: dict[str, Any] = {}
    for key, source in template.items():
        if source.startswith("="):
            filled[key] = json.loads(source[1:])
            continue
        wrap = source.startswith("[") and source.endswith("]")
        inner = source[1:-1] if wrap else source
        if inner.startswith("{{out:"):
            value = _dig(out or {}, inner[6:-2]) if out is not None else inner
        else:
            value = _dig(params, inner)
        filled[key] = [value] if wrap and not isinstance(value, list) else value
    return filled


def undo_for(service: str, operation: str, params: dict[str, Any], region: str = "") -> tuple[str, dict[str, Any], str]:
    """(reversibility, undo step, what an abort waits for) for one AWS call. The undo keeps {{out:}} until the call ran."""
    key = (service.lower(), _snake(operation))
    if key not in _UNDO:
        return "irreversible", {}, ""
    rev, op, template, waits = _UNDO[key]
    undo_params = _fill(template, params, None)
    return rev, {"tool": "aws.call", "args": {"service": key[0], "operation": op, "params": json.dumps(undo_params, sort_keys=True), "region": region, "undo_of": key[1]}}, waits


def resolve_undo(undo_args: dict[str, Any], out: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Fill {{out:...}} in an undo's params from what the approved call returned."""
    try:
        params = json.loads(str(undo_args.get("params") or "{}"))
    except ValueError:
        params = {}
    text = json.dumps(params)
    if "{{out:" not in text:
        return params
    filled: dict[str, Any] = {}
    for key, value in params.items():
        if isinstance(value, str) and value.startswith("{{out:"):
            filled[key] = _dig(out or {}, value[6:-2])
        elif isinstance(value, list) and len(value) == 1 and isinstance(value[0], str) and value[0].startswith("{{out:"):
            got = _dig(out or {}, value[0][6:-2])
            filled[key] = got if isinstance(got, list) else [got]
        else:
            filled[key] = value
    return filled


def _waiter(client: Any, name: str, params: dict[str, Any], timeout: float) -> tuple[bool, str]:
    try:
        waiter = client.get_waiter(name)
        delay = 10
        waiter.wait(**params, WaiterConfig={"Delay": delay, "MaxAttempts": max(1, int(timeout // delay))})
        return True, ""
    except Exception as exc:
        return False, str(exc).splitlines()[0][:200]


def wait_done(service: str, operation: str, params: dict[str, Any], out: Optional[dict[str, Any]], region: str = "", timeout: float = 1800.0, client_factory=None) -> dict[str, Any]:
    """Wait until AWS has finished what the approved call started (an abort undoes only finished work)."""
    key = (service.lower(), _snake(operation))
    if key not in _WAIT:
        return {"ok": True, "summary": ""}
    if client_factory is None:
        sess = session()
        if sess is None:
            return {"ok": False, "summary": "AWS is not connected."}
        client_factory = lambda name: sess.client(name, region_name=region_for(name, region))  # noqa: E731
    name, template = _WAIT[key]
    ok, why = _waiter(client_factory(key[0]), name, _fill(template, params, out), timeout)
    return {"ok": ok, "summary": f"AWS finished {key[1]}." if ok else f"AWS did not finish {key[1]} in time: {why}"}


def wait_gone(service: str, operation: str, params: dict[str, Any], out: Optional[dict[str, Any]], region: str = "", timeout: float = 1800.0, client_factory=None) -> dict[str, Any]:
    key = (service.lower(), _snake(operation))
    if key not in _GONE:
        return {"ok": True, "summary": ""}
    if client_factory is None:
        sess = session()
        if sess is None:
            return {"ok": False, "summary": "AWS is not connected."}
        client_factory = lambda name: sess.client(name, region_name=region_for(name, region))  # noqa: E731
    name, template = _GONE[key]
    ok, why = _waiter(client_factory(key[0]), name, _fill(template, params, out), timeout)
    return {"ok": ok, "summary": "Verified gone." if ok else f"Not verified gone: {why}"}


def precheck(service: str, operation: str, params: dict[str, Any], region: str = "", client_factory=None) -> dict[str, Any]:
    """Just before an approved create runs: the thing must not exist already (the plan said it would be new)."""
    key = (service.lower(), _snake(operation))
    checks = {
        ("s3", "create_bucket"): ("head_bucket", {"Bucket": params.get("Bucket")}),
        ("sqs", "create_queue"): ("get_queue_url", {"QueueName": params.get("QueueName")}),
        ("logs", "create_log_group"): None,
    }
    if key not in checks or checks[key] is None:
        return {"ok": True, "summary": ""}
    if client_factory is None:
        sess = session()
        if sess is None:
            return {"ok": True, "summary": ""}
        client_factory = lambda name: sess.client(name, region_name=region_for(name, region))  # noqa: E731
    op, call_params = checks[key]
    try:
        getattr(client_factory(key[0]), op)(**call_params)
    except Exception:
        return {"ok": True, "summary": ""}  # not found: as the plan expected
    return {"ok": False, "summary": f"MISMATCH: {key[0]} {json.dumps(call_params)} already exists, but the approved plan creates it. Nothing was run."}


def route53_current(zone: str, name: str, rtype: str, client=None) -> dict[str, Any]:
    """The record as it is now (before an approved upsert), so its undo can put it back. {} when there is none."""
    if client is None:
        sess = session()
        if sess is None:
            return {}
        client = sess.client("route53")
    try:
        zones = client.list_hosted_zones().get("HostedZones", [])
        picked = [z for z in zones if z["Id"].split("/")[-1] == zone.split("/")[-1] or z["Name"].rstrip(".").lower() == zone.rstrip(".").lower()] if zone else find_zone(name, zones)[:1]
        if not picked:
            return {}
        fqdn = name.rstrip(".").lower() + "."
        res = client.list_resource_record_sets(HostedZoneId=picked[0]["Id"].split("/")[-1], StartRecordName=fqdn, StartRecordType=rtype.upper(), MaxItems="1")
        for rec in res.get("ResourceRecordSets", []):
            if rec.get("Name", "").lower() == fqdn and rec.get("Type") == rtype.upper():
                return {"value": ",".join(r["Value"] for r in rec.get("ResourceRecords", [])), "ttl": rec.get("TTL", 300)}
    except Exception:
        return {}
    return {}


def route53_wait(change_id: str, timeout: float = 600.0, client=None) -> dict[str, Any]:
    if not change_id:
        return {"ok": True, "summary": ""}
    if client is None:
        sess = session()
        if sess is None:
            return {"ok": False, "summary": "AWS is not connected."}
        client = sess.client("route53")
    ok, why = _waiter(client, "resource_record_sets_changed", {"Id": change_id}, timeout)
    return {"ok": ok, "summary": "Route 53 change is INSYNC." if ok else f"Route 53 change not INSYNC: {why}"}
