"""The Google Cloud part of the security audit. The connected account may only read (cloud-platform.read-only), so every
finding here comes with gcloud commands for a person instead of steps the agent could run."""

from __future__ import annotations

import datetime as _dt
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional

import httpx

EVERYONE = {"0.0.0.0/0", "::/0"}
PUBLIC = {"allUsers": "everyone", "allAuthenticatedUsers": "everyone with a Google account"}


def merged(ranges: list[tuple[int, int]]) -> list[list[int]]:
    out: list[list[int]] = []
    for low, high in sorted(ranges):
        if out and low <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], high)
        else:
            out.append([low, high])
    return out


def _minus(range_: tuple[int, int], cuts: list[tuple[int, int]]) -> list[tuple[int, int]]:
    parts = [range_]
    for low, high in cuts:
        parts = [p for a, b in parts for p in ([(a, b)] if high < a or low > b else [(a, low - 1), (high + 1, b)]) if p[0] <= p[1]]
    return parts


def _tcp(entries: list[dict[str, Any]], protocol: str = "tcp") -> list[tuple[int, int]]:
    out = []
    for entry in entries or []:
        if str(entry.get("IPProtocol")).lower() not in {protocol, "all", "6" if protocol == "tcp" else "17"}:
            continue
        for port in entry.get("ports") or ["0-65535"]:
            low, _, high = str(port).partition("-")
            out.append((int(low), int(high or low)))
    return out


class Audit:
    """get(url, params) -> (status, json). Tests pass a fake."""

    def __init__(self, get: Callable[[str, dict[str, str]], tuple[int, dict[str, Any]]], post: Optional[Callable[[str, dict[str, Any]], tuple[int, dict[str, Any]]]] = None):
        self.get, self.post = get, post
        self.findings: list[dict[str, Any]] = []
        self.checked: list[str] = []
        self.missing: list[str] = []
        self.exposures: list[dict[str, Any]] = []
        self.ips: set[str] = set()
        self.ips_complete = True
        self.zones: list[dict[str, Any]] = []
        self.services: list[dict[str, str]] = []
        self.coverage: list[dict[str, Any]] = []

    def _list(self, what: str, url: str, key: str, refused: list[str], **params: str) -> Optional[list[Any]]:
        rows: list[Any] = []
        for _ in range(50):
            status, body = self.get(url, params)
            if status >= 400:
                # A service that was never turned on in the project holds nothing.
                if "SERVICE_DISABLED" in str(body) or "has not been used" in str(body):
                    return []
                refused.append(f"{what} ({status})")
                return None
            part = body.get(key) or []
            rows.extend(part.values() if isinstance(part, dict) else part)
            token = body.get("nextPageToken")
            if not token:
                break
            params = {**params, "pageToken": str(token)}
        return rows

    def add(self, **finding: Any) -> None:
        self.findings.append(finding)

    def run(self, projects: list[str]) -> dict[str, Any]:
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(self._project, projects))
        return {"findings": self.findings, "checked": self.checked, "missing": self.missing, "exposures": self.exposures, "ips": sorted(self.ips), "ips_complete": self.ips_complete, "zones": self.zones, "services": self.services, "coverage": self.coverage}

    def _project(self, project: str) -> None:
        refused: list[str] = []
        compute = f"https://compute.googleapis.com/compute/v1/projects/{project}"
        firewalls = self._list("firewall rules", f"{compute}/global/firewalls", "items", refused)
        scopes = self._list("servers", f"{compute}/aggregated/instances", "items", refused)
        addresses = self._list("addresses", f"{compute}/aggregated/addresses", "items", refused)
        if scopes is None or addresses is None:
            self.ips_complete = False
        for scope in addresses or []:
            for row in scope.get("addresses") or []:
                if row.get("address") and row.get("addressType", "EXTERNAL") == "EXTERNAL":
                    self.ips.add(row["address"])
                    if row.get("status") == "RESERVED":
                        self.add(rule="unused-ip", severity="low", area="Exposure", target=row["address"], title=f"The public IP {row['address']} is attached to nothing", evidence=f"{row.get('name')} in the project {project} is reserved and not in use.", risk="It costs money, and the next machine it is attached to is public at once.", solution=["Check that no DNS record points at it.", "Release it."], commands=[f"gcloud compute addresses delete {row.get('name')} --project {project}"])
        machines = [m for scope in scopes or [] for m in scope.get("instances") or []]
        for machine in machines:
            self._machine(project, machine, firewalls)
        buckets = self._list("storage buckets", "https://storage.googleapis.com/storage/v1/b", "items", refused, project=project)
        for bucket in buckets or []:
            self._bucket(project, bucket, refused)
        databases = self._list("Cloud SQL", f"https://sqladmin.googleapis.com/v1/projects/{project}/instances", "items", refused)
        for db in databases or []:
            self._database(project, db)
        self._roles(project, refused)
        more = self._more(project, machines, scopes, refused)
        for zone in self._list("DNS zones", f"https://dns.googleapis.com/dns/v1/projects/{project}/managedZones", "managedZones", refused) or []:
            if zone.get("visibility") == "private":
                continue
            rows = self._list("DNS records", f"https://dns.googleapis.com/dns/v1/projects/{project}/managedZones/{zone['name']}/rrsets", "rrsets", refused)
            if rows is not None:
                self.zones.append({"zone": str(zone.get("dnsName", "")).rstrip("."), "records": [{"name": str(r.get("name", "")).rstrip("."), "type": r["type"], "values": [str(v).rstrip(".") for v in r.get("rrdatas") or []]} for r in rows if r.get("type") != "SOA"]})
        self.checked.append(f"Google Cloud project {project}: {len(machines)} servers, {len(firewalls or [])} firewall rules, {len(buckets or [])} buckets, {len(databases or [])} databases")
        self._cover(project, {"Servers, addresses and firewall rules": None if scopes is None or firewalls is None else len(machines), "Storage buckets": None if buckets is None else len(buckets), "Cloud SQL databases": None if databases is None else len(databases), **more}, refused)
        if refused:
            self.missing.append(f"Google Cloud did not let the agent read {', '.join(sorted(set(refused))[:6])} in {project}. The roles Viewer and Security Reviewer allow these reads.")

    def _cover(self, project: str, parts: dict[str, Optional[int]], refused: list[str]) -> None:
        for part, count in parts.items():
            self.coverage.append({"part": part, "count": count or 0, "state": "not checked" if count is None else "checked", "note": f"{project}{': Google refused the read' if count is None else ''}"})

    def _more(self, project: str, machines: list[dict[str, Any]], scopes: Optional[list[Any]], refused: list[str]) -> dict[str, Optional[int]]:
        """Service accounts and their keys, Cloud Run, Kubernetes, BigQuery, network logs."""
        wide = [m["name"] for m in machines if any(str(a.get("email", "")).endswith("-compute@developer.gserviceaccount.com") and any(s.endswith("/cloud-platform") for s in a.get("scopes") or []) for a in m.get("serviceAccounts") or [])]
        if wide:
            self.add(rule="vm-full-rights", severity="high", area="Access", target=project, title=f"Whoever breaks into {len(wide)} of your servers may control the project {project}", evidence=f"They run as the default account with access to every Google API: {', '.join(wide[:8])}. By default that account is Editor.", risk="Any program on the server can use that account without a password.", solution=["Make a service account per server with only the roles it needs.", "Stop the server, change its account, and start it again."], commands=[f"gcloud compute instances set-service-account {wide[0]} --project {project} --service-account <account> --scopes cloud-platform"], effect="The server is off for a minute.", sure=False)
        accounts = self._list("service accounts", f"https://iam.googleapis.com/v1/projects/{project}/serviceAccounts", "accounts", refused)
        limit = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=180)
        old = []
        for row in (accounts or [])[:100]:
            for k in self._list("service account keys", f"https://iam.googleapis.com/v1/{row['name']}/keys", "keys", refused, keyTypes="USER_MANAGED") or []:
                try:
                    made = _dt.datetime.fromisoformat(str(k.get("validAfterTime")).replace("Z", "+00:00"))
                except ValueError:
                    continue
                if made < limit and not k.get("disabled"):
                    old.append(f"{row.get('email')} ({made:%Y-%m-%d})")
        if old:
            self.add(rule="old-sa-key", severity="medium", area="Access", target=project, title=f"{len(old)} Google key files in {project} are older than half a year", evidence=", ".join(old[:8]), risk="A key file is a password without a second factor, and old ones end up in code and laptops.", solution=["Find what uses each key.", "Make a new one there, or better attach the account to the server and use no file.", "Delete the old key."], commands=[f"gcloud iam service-accounts keys list --iam-account <account> --project {project}"], effect="Whatever still uses a deleted key loses access.")
        runs = self._list("Cloud Run", f"https://run.googleapis.com/v2/projects/{project}/locations/-/services", "services", refused)
        free = []
        for row in (runs or [])[:200]:
            status, policy = self.get(f"https://run.googleapis.com/v2/{row['name']}:getIamPolicy", {})
            if status >= 400:
                refused.append(f"who may call Cloud Run services ({status})")
            elif any(m in PUBLIC for b in policy.get("bindings") or [] for m in b.get("members") or []):
                free.append(row["name"].split("/")[-1])
        if free:
            self.add(rule="run-public", severity="low", area="Exposure", target=project, title=f"Everybody can call {len(free)} Cloud Run services in {project}", evidence=", ".join(free[:10]), risk="That is right for a website. An internal service is open to strangers, at your cost.", solution=["Check each one, and ask for a sign-in where the public has no business."], commands=[f"gcloud run services remove-iam-policy-binding {free[0]} --project {project} --region <region> --member allUsers --role roles/run.invoker"], sure=False)
        status, body = self.get(f"https://container.googleapis.com/v1/projects/{project}/locations/-/clusters", {})
        clusters = body.get("clusters") or [] if status < 400 or "SERVICE_DISABLED" in str(body) or "has not been used" in str(body) else None
        if clusters is None:
            refused.append(f"Kubernetes ({status})")
        for row in clusters or []:
            if not (row.get("privateClusterConfig") or {}).get("enablePrivateEndpoint") and not (row.get("masterAuthorizedNetworksConfig") or {}).get("enabled"):
                self.add(rule="gke-open", severity="high", area="Exposure", target=row["name"], title=f"The Kubernetes API of {row['name']} is open to the internet", evidence=f"It has a public address and no list of allowed networks. Project {project}.", risk="A leaked login works from anywhere.", solution=["Allow only your office, VPN and pipeline addresses."], commands=[f"gcloud container clusters update {row['name']} --project {project} --location {row.get('location', '<location>')} --enable-master-authorized-networks --master-authorized-networks <address>/32"], effect="kubectl from other addresses stops working.")
        sets = self._list("BigQuery", f"https://bigquery.googleapis.com/bigquery/v2/projects/{project}/datasets", "datasets", refused)
        for row in (sets or [])[:100]:
            ref = (row.get("datasetReference") or {}).get("datasetId", "")
            status, detail = self.get(f"https://bigquery.googleapis.com/bigquery/v2/projects/{project}/datasets/{ref}", {})
            if status < 400 and any(a.get("specialGroup") == "allAuthenticatedUsers" or a.get("iamMember") in PUBLIC for a in detail.get("access") or []):
                self.add(rule="bigquery-public", severity="critical", area="Data leak", target=ref, title=f"Everybody can read the BigQuery data in {ref}", evidence=f"Its access list names the public. Project {project}.", risk="Your tables can be copied by strangers.", solution=["Take the public entry off the access list today."])
        nets = self._list("subnets", f"https://compute.googleapis.com/compute/v1/projects/{project}/aggregated/subnetworks", "items", refused)
        rows = [s for part in nets or [] for s in part.get("subnetworks") or []]
        if machines and rows and not any(s.get("enableFlowLogs") or (s.get("logConfig") or {}).get("enable") for s in rows):
            self.add(rule="no-flow-logs", severity="medium", area="Monitoring", target=project, title=f"Nobody records who connects to the network of {project}", evidence="Flow logs are off on every subnet.", risk="After an attack you cannot see where it came from.", solution=["Turn on flow logs for the subnets with servers."], commands=[f"gcloud compute networks subnets update <subnet> --project {project} --region <region> --enable-flow-logs"], effect="It adds a storage cost that grows with the traffic.")
        size = lambda x: None if x is None else len(x)  # noqa: E731
        return {"Access rights (IAM), service accounts and keys": size(accounts), "Cloud Run and Kubernetes": None if runs is None or clusters is None else len(runs) + len(clusters), "BigQuery data sets": size(sets), "Networks and flow logs": None if nets is None else len(rows)}

    def _machine(self, project: str, machine: dict[str, Any], firewalls: Optional[list[dict[str, Any]]]) -> None:
        tags = set((machine.get("tags") or {}).get("items") or [])
        accounts = {a.get("email") for a in machine.get("serviceAccounts") or []}
        for card in machine.get("networkInterfaces") or []:
            public = next((a.get("natIP") for a in card.get("accessConfigs") or [] if a.get("natIP")), "")
            if not public:
                continue
            self.ips.add(public)
            network = str(card.get("network") or "").split("/projects/")[-1]
            rules = []
            for rule in firewalls or []:
                if rule.get("disabled") or rule.get("direction") != "INGRESS" or str(rule.get("network") or "").split("/projects/")[-1] != network:
                    continue
                if not set(rule.get("sourceRanges") or []) & EVERYONE:
                    continue
                if (rule.get("targetTags") and not tags & set(rule["targetTags"])) or (rule.get("targetServiceAccounts") and not accounts & set(rule["targetServiceAccounts"])):
                    continue
                rules.append(rule)
            # The lowest number wins, and at the same number a deny wins.
            rules.sort(key=lambda r: (int(r.get("priority", 1000)), 0 if r.get("denied") else 1))
            denied: list[tuple[int, int]] = []
            opened: list[tuple[int, int]] = []
            used = []
            for rule in rules:
                if rule.get("denied"):
                    denied += _tcp(rule["denied"])
                    continue
                left = [p for r in _tcp(rule.get("allowed") or []) for p in _minus(r, denied)]
                if left:
                    opened += left
                    used.append(rule)
            shut: list[tuple[int, int]] = []
            udp: list[tuple[int, int]] = []
            for rule in rules:
                if rule.get("denied"):
                    shut += _tcp(rule["denied"], "udp")
                else:
                    left = [p for r in _tcp(rule.get("allowed") or [], "udp") for p in _minus(r, shut)]
                    udp += left
                    used += [rule] if left and rule not in used else []
            if opened or udp:
                self.exposures.append({"machine": machine["name"], "ip": public, "open": merged(opened), "udp": merged(udp), "rules": [f"firewall rule {r['name']} allows any source" for r in used], "shared": [machine["name"]], "commands": [f"gcloud compute firewall-rules update {r['name']} --project {project} --source-ranges <address>/32" for r in used]})

    def _bucket(self, project: str, bucket: dict[str, Any], refused: list[str]) -> None:
        name = bucket["name"]
        self.services.append({"name": name, "host": f"{name}.storage", "kind": "storage", "source": "gcp"})
        status, policy = self.get(f"https://storage.googleapis.com/storage/v1/b/{name}/iam", {})
        if status >= 400:
            refused.append(f"who may read some buckets ({status})")
            return
        given = [(PUBLIC[m], b.get("role", "")) for b in policy.get("bindings") or [] for m in b.get("members") or [] if m in PUBLIC]
        config = bucket.get("iamConfiguration") or {}
        guarded = config.get("publicAccessPrevention") == "enforced"
        if given and not guarded:
            self.add(rule="public-bucket", severity="critical", area="Data leak", target=name, title=f"The Google bucket {name} is public", evidence="; ".join(f"{who} has {role}" for who, role in given) + f". Project {project}.", risk="Its files can be read without signing in.", solution=["Check whether a website uses these files.", "Turn on public access prevention."], commands=[f"gcloud storage buckets update gs://{name} --public-access-prevention"], effect="Pages that load files from it without signing in stop showing them.")
        elif not (config.get("uniformBucketLevelAccess") or {}).get("enabled") and not guarded:
            self.add(rule="bucket-acls", severity="low", area="Data leak", target=name, title=f"Single files in the Google bucket {name} can be made public", evidence=f"Uniform access and public access prevention are off. Project {project}.", risk="One file shared by mistake is hard to notice.", solution=["Turn on public access prevention."], commands=[f"gcloud storage buckets update gs://{name} --public-access-prevention"])

    def _database(self, project: str, db: dict[str, Any]) -> None:
        name = db.get("name", "")
        settings = db.get("settings") or {}
        net = settings.get("ipConfiguration") or {}
        open_to = [n.get("value") for n in net.get("authorizedNetworks") or [] if n.get("value") in EVERYONE]
        if net.get("ipv4Enabled") and open_to:
            self.add(rule="db-everyone", severity="critical", area="Exposure", target=name, title=f"The Cloud SQL database {name} is open to the internet", evidence=f"0.0.0.0/0 is an authorized network. Project {project}.", risk="Anyone can try passwords on your database.", solution=["List the addresses that need it.", "Replace 0.0.0.0/0 with them, or use a private address."], commands=[f"gcloud sql instances patch {name} --project {project} --authorized-networks <address>/32"], effect="Everything that connects from another address is cut off.")
        if net.get("ipv4Enabled") and net.get("sslMode", "ALLOW_UNENCRYPTED_AND_ENCRYPTED") == "ALLOW_UNENCRYPTED_AND_ENCRYPTED" and not net.get("requireSsl"):
            self.add(rule="db-plain", severity="medium", area="Configuration", target=name, title=f"The Cloud SQL database {name} accepts unencrypted connections", evidence=f"It has a public address and does not require TLS. Project {project}.", risk="Passwords and data can be read on the way.", solution=["Require TLS once the apps use it."], commands=[f"gcloud sql instances patch {name} --project {project} --ssl-mode ENCRYPTED_ONLY"], effect="Apps that connect without TLS stop working.")
        if not (settings.get("backupConfiguration") or {}).get("enabled") and db.get("instanceType") != "READ_REPLICA_INSTANCE":
            self.add(rule="db-no-backup", severity="high", area="Configuration", target=name, title=f"The Cloud SQL database {name} has no backups", evidence=f"Automatic backups are off. Project {project}.", risk="After a mistake or an attack the data is gone.", solution=["Turn on daily backups."], commands=[f"gcloud sql instances patch {name} --project {project} --backup-start-time 02:00"])

    def _roles(self, project: str, refused: list[str]) -> None:
        if self.post is None:
            return
        status, policy = self.post(f"https://cloudresourcemanager.googleapis.com/v3/projects/{project}:getIamPolicy", {})
        if status >= 400:
            refused.append(f"who has access ({status})")
            return
        for binding in policy.get("bindings") or []:
            role, members = binding.get("role", ""), binding.get("members") or []
            for member in members:
                if member in PUBLIC:
                    self.add(rule=f"project-public:{role}", severity="critical", area="Access", target=project, title=f"{PUBLIC[member].capitalize()} has the role {role} in the project {project}", evidence="The project's access list names the public.", risk="Strangers can use your project with that role.", solution=["Remove this access now."], commands=[f"gcloud projects remove-iam-policy-binding {project} --member={member} --role={role}"])
            robots = [m.split(":", 1)[1] for m in members if m.startswith("serviceAccount:")]
            if role in {"roles/owner", "roles/editor"} and robots:
                self.add(rule=f"app-full-rights:{role}", severity="medium", area="Access", target=project, title=f"{len(robots)} service accounts can change everything in {project}", evidence=f"{role}: {', '.join(robots[:6])}.", risk="Any server that runs with such an account, or any leaked key of it, controls the whole project.", solution=["Give each service account only the roles it needs.", "Then remove the wide role."], commands=[f"gcloud projects get-iam-policy {project}"], effect="A service that needs a right you leave out stops working.")


def run() -> dict[str, Any]:
    """The audit with the connected Google account. {"connected": False} when there is none."""
    from app.connect.accounts import _gcp_projects, access_token

    token = access_token("gcp")
    if not token:
        return {"connected": False}
    projects, warning = _gcp_projects(token)
    with httpx.Client(timeout=30, headers={"Authorization": f"Bearer {token}"}) as client:

        def ask(method: str, url: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
            try:
                res = client.request(method, url, **kwargs)
                body = res.json()
            except (httpx.HTTPError, ValueError):
                return 599, {}
            return res.status_code, body if isinstance(body, dict) else {}

        body = Audit(lambda url, params: ask("GET", url, params=params), lambda url, data: ask("POST", url, json=data)).run(projects[:100])
    if warning:
        body["missing"].append(warning)
    return {"connected": True, **body}
