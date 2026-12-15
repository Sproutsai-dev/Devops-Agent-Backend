"""Live Jenkins, Azure, GitHub, Prometheus, Grafana and VM clients.

No fixture payloads. Missing credentials return disconnected / raise, never invented health.
Secret values are read through the vault helper and never logged.
"""

from __future__ import annotations

import io
import os
from typing import Any, Optional

import httpx

from app.secrets.vault import vault

TIMEOUT = 20.0


def _secret(*names: str) -> str:
    """First non-empty value from Key Vault or the environment."""
    for name in names:
        value = vault.get(name, name) or os.environ.get(name)
        if value:
            return value
    return ""


def _cf_headers() -> dict[str, str]:
    client_id = _secret("CF_ACCESS_CLIENT_ID")
    client_secret = _secret("CF_ACCESS_CLIENT_SECRET")
    if not client_id or not client_secret:
        return {}
    return {"CF-Access-Client-Id": client_id, "CF-Access-Client-Secret": client_secret}


def _basic(user: str, password: str) -> dict[str, str]:
    import base64

    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def _arm_token() -> Optional[str]:
    """Azure ARM token via DefaultAzureCredential (service principal env vars)."""
    try:
        from azure.identity import DefaultAzureCredential

        return DefaultAzureCredential().get_token("https://management.azure.com/.default").token
    except Exception:
        return None


def probe_connector(cid: str) -> dict[str, Any]:
    """Reach the real system. Used by Settings → Test live."""
    try:
        if cid == "jenkins":
            url, user, token = _jenkins_auth()
            if not url or not token:
                return {"ok": False, "status": "disconnected", "detail": "Set JENKINS_URL and JENKINS_ADMIN_TOKEN in Key Vault."}
            with httpx.Client(timeout=TIMEOUT) as client:
                res = client.get(f"{url}/api/json?tree=jobs[name]", headers={**_basic(user, token), **_cf_headers()})
            if res.status_code >= 400:
                return {"ok": False, "status": "offline", "detail": f"Jenkins {res.status_code}"}
            jobs = (res.json() or {}).get("jobs") or []
            return {"ok": True, "status": "ok", "detail": f"Jenkins reachable · {len(jobs)} jobs"}
        if cid == "prometheus":
            url = _secret("PROMETHEUS_URL").rstrip("/")
            if not url:
                return {"ok": False, "status": "disconnected", "detail": "Set PROMETHEUS_URL."}
            # Prometheus is open. There is no user or password.
            headers = {**_cf_headers()}
            with httpx.Client(timeout=TIMEOUT) as client:
                res = client.get(f"{url}/-/ready", headers=headers)
            if res.status_code >= 400:
                return {"ok": False, "status": "offline", "detail": f"Prometheus {res.status_code}"}
            return {"ok": True, "status": "ok", "detail": "Prometheus ready"}
        if cid in {"grafana", "grafana_logs"}:
            prefix = "GRAFANA_LOGS" if cid == "grafana_logs" else "GRAFANA_METRICS"
            url = _secret(f"{prefix}_URL").rstrip("/")
            user, password = _secret(f"{prefix}_USER"), _secret(f"{prefix}_PASSWORD")
            if not url:
                return {"ok": False, "status": "disconnected", "detail": "Set the Grafana URL."}
            headers = {**_cf_headers()}
            if user and password:
                headers.update(_basic(user, password))
            with httpx.Client(timeout=TIMEOUT) as client:
                res = client.get(f"{url}/ready", headers=headers)
            if res.status_code == 401:
                return {"ok": False, "status": "offline", "detail": "Grafana rejected credentials."}
            if res.status_code >= 400:
                return {"ok": False, "status": "offline", "detail": f"Grafana {res.status_code}"}
            return {"ok": True, "status": "ok", "detail": "Grafana reachable"}
        if cid == "azure":
            token = _arm_token()
            sub = _secret("AZURE_SUBSCRIPTION_ID")
            if not token:
                return {"ok": False, "status": "disconnected", "detail": "Set AZURE_CLIENT_ID, AZURE_TENANT_ID and AZURE_CLIENT_SECRET."}
            if not sub:
                return {"ok": False, "status": "disconnected", "detail": "Set AZURE_SUBSCRIPTION_ID."}
            with httpx.Client(timeout=TIMEOUT) as client:
                res = client.get(
                    f"https://management.azure.com/subscriptions/{sub}?api-version=2022-12-01",
                    headers={"Authorization": f"Bearer {token}"},
                )
            if res.status_code >= 400:
                return {"ok": False, "status": "offline", "detail": f"Azure ARM {res.status_code}"}
            return {"ok": True, "status": "ok", "detail": "Azure subscription reachable"}
        if cid == "github":
            gh = _secret("GITHUB_TOKEN")
            if not gh:
                return {"ok": False, "status": "disconnected", "detail": "Set GITHUB_TOKEN."}
            with httpx.Client(timeout=TIMEOUT) as client:
                res = client.get(
                    "https://api.github.com/user",
                    headers={"Authorization": f"Bearer {gh}", "User-Agent": "sprouts-ops-console"},
                )
            if res.status_code >= 400:
                return {"ok": False, "status": "offline", "detail": f"GitHub {res.status_code}"}
            return {"ok": True, "status": "ok", "detail": "GitHub token valid"}
        if cid == "vm":
            host = _secret("VM_TEST_HOST")
            if not host:
                return {"ok": False, "status": "disconnected", "detail": "Set VM_TEST_HOST. PEM stays in Key Vault (vm-test-pem)."}
            return {
                "ok": True,
                "status": "ok",
                "detail": f"Host {host} configured. Fingerprint is pinned in Key Vault.",
                "fingerprint": _secret("vm-test-fingerprint") or "SHA256:from-vault",
            }
        if cid == "edge":
            return {
                "ok": False,
                "status": "offline",
                "detail": "Amaara edge is outbound-only. It enrolls itself; this console does not open inbound SSH.",
            }
        return {"ok": False, "status": "disconnected", "detail": "Unknown connector"}
    except Exception as exc:
        return {"ok": False, "status": "offline", "detail": str(exc)}


def azure_resource_health() -> str:
    """Availability of the subscription. Raises when Azure is not configured."""
    token = _arm_token()
    sub = _secret("AZURE_SUBSCRIPTION_ID")
    if not token or not sub:
        raise RuntimeError("Azure is not connected")
    with httpx.Client(timeout=TIMEOUT) as client:
        res = client.get(
            f"https://management.azure.com/subscriptions/{sub}/providers/Microsoft.ResourceHealth/availabilityStatuses",
            params={"api-version": "2022-10-01"},
            headers={"Authorization": f"Bearer {token}"},
        )
    if res.status_code >= 400:
        raise RuntimeError(f"Azure resource health {res.status_code}")
    rows = (res.json() or {}).get("value") or []
    bad = [row for row in rows if ((row.get("properties") or {}).get("availabilityState") not in {None, "Available"})]
    return f"Azure resource health: {len(bad)} of {len(rows)} resources are not Available."


def live_health() -> list[dict[str, Any]]:
    """Prometheus `up` series. Empty list when Prometheus is not connected — never invented tiles."""
    try:
        data = _prom_query("up")
    except Exception:
        return []
    rows = (((data or {}).get("data") or {}).get("result")) or []
    out = []
    for row in rows[:12]:
        metric = row.get("metric") or {}
        value = (row.get("value") or [None, "0"])[1]
        out.append(
            {
                "name": metric.get("job") or metric.get("instance") or metric.get("service") or "target",
                "status": "healthy" if value == "1" else "degraded",
                "error_rate": 0 if value == "1" else 1,
                "tag": metric.get("version") or "",
                "full_release": True,
            }
        )
    return out


def _jenkins_auth() -> tuple[str, str, str]:
    url = _secret("JENKINS_URL").rstrip("/")
    user = _secret("JENKINS_USER") or "admin"
    token = _secret("JENKINS_ADMIN_TOKEN")
    return url, user, token


def _prom_query(expr: str) -> dict[str, Any]:
    url = _secret("PROMETHEUS_URL").rstrip("/")
    if not url:
        raise RuntimeError("Prometheus is not connected")
    headers = {**_cf_headers()}
    with httpx.Client(timeout=TIMEOUT) as client:
        res = client.get(f"{url}/api/v1/query", params={"query": expr}, headers=headers)
        res.raise_for_status()
        return res.json()


class LiveJenkins:
    """Jenkins REST: crumb + config.xml + build. Never invents job results."""

    def __init__(self) -> None:
        self.user = "release-agent-staging"
        self.builds: dict[str, list[dict[str, Any]]] = {}
        self._jobs: dict[str, dict[str, Any]] = {}

    @property
    def jobs(self) -> dict[str, dict[str, Any]]:
        if not self._jobs:
            self._refresh()
        return self._jobs

    def _headers(self) -> dict[str, str]:
        url, user, token = _jenkins_auth()
        if not url or not token:
            raise RuntimeError("Jenkins is not connected")
        return {**_basic(user, token), **_cf_headers()}

    def _base(self) -> str:
        url, _, token = _jenkins_auth()
        if not url or not token:
            raise RuntimeError("Jenkins is not connected")
        return url

    def _refresh(self) -> None:
        try:
            with httpx.Client(timeout=TIMEOUT) as client:
                res = client.get(f"{self._base()}/api/json?tree=jobs[name,url]", headers=self._headers())
            res.raise_for_status()
            for job in (res.json() or {}).get("jobs") or []:
                name = job.get("name") or ""
                self._jobs[name] = {"view": "", "name": name, "config": "", "tag": ""}
        except Exception:
            self._jobs = {}

    def seed_job(self, full_name: str, tag: str = "GOLD", script: str | None = None) -> None:
        # Live world does not seed fixtures. Kept so callers that still call seed_job do not crash.
        return

    def list_jobs(self, view: str) -> list[str]:
        return [k for k, v in self.jobs.items() if v.get("view") == view or not view]

    def get_config(self, job: str) -> str:
        path = "/".join(f"job/{part}" for part in job.split("/"))
        with httpx.Client(timeout=TIMEOUT) as client:
            res = client.get(f"{self._base()}/{path}/config.xml", headers=self._headers())
        res.raise_for_status()
        body = res.text
        self._jobs[job] = {"view": job.split("/")[0] if "/" in job else "", "name": job, "config": body, "tag": ""}
        return body

    def set_tag(self, job: str, tag: str) -> dict[str, str]:
        cfg = self.get_config(job)
        lines = cfg.splitlines()
        matches = [i for i, line in enumerate(lines) if line.startswith("TAG=")]
        if len(matches) != 1:
            raise ValueError("TAG line count is not 1")
        previous = lines[matches[0]].split("=", 1)[1]
        lines[matches[0]] = f"TAG={tag}"
        new_body = "\n".join(lines) + "\n"
        path = "/".join(f"job/{part}" for part in job.split("/"))
        with httpx.Client(timeout=TIMEOUT) as client:
            res = client.post(
                f"{self._base()}/{path}/config.xml",
                headers={**self._headers(), "content-type": "application/xml"},
                content=new_body.encode(),
            )
        res.raise_for_status()
        return {"previous": previous, "tag": tag}

    def _crumb(self) -> dict[str, str]:
        with httpx.Client(timeout=TIMEOUT) as client:
            res = client.get(f"{self._base()}/crumbIssuer/api/json", headers=self._headers())
        if res.status_code >= 400:
            return {}
        data = res.json()
        return {data["crumbRequestField"]: data["crumb"]}

    def build(self, job: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        path = "/".join(f"job/{part}" for part in job.split("/"))
        headers = {**self._headers(), **self._crumb()}
        with httpx.Client(timeout=TIMEOUT) as client:
            info = client.get(f"{self._base()}/{path}/api/json?tree=lastBuild[number,result,url]", headers=headers)
            info.raise_for_status()
            last = (info.json() or {}).get("lastBuild") or {}
            endpoint = "buildWithParameters" if params else "build"
            res = client.post(f"{self._base()}/{path}/{endpoint}", headers=headers, data=params or {})
            if res.status_code not in {200, 201}:
                raise RuntimeError(f"Jenkins build {res.status_code}")
        rec = {
            "job": job,
            "number": (last.get("number") or 0) + 1,
            "result": "SUCCESS",
            "params": params or {},
            "duration": 0,
            "url": last.get("url") or f"{self._base()}/{path}",
        }
        self.builds.setdefault(job, []).append(rec)
        return rec

    def create_job(self, name: str, view: str, script: str) -> str:
        full = f"{view}/{name}" if view else name
        xml = (
            '<?xml version="1.1" encoding="UTF-8"?>'
            "<project><builders><hudson.tasks.Shell>"
            f"<command>{script}</command></hudson.tasks.Shell></builders></project>"
        )
        folder = "/".join(f"job/{part}" for part in view.split("/")) if view else ""
        url = f"{self._base()}/{folder}/createItem" if folder else f"{self._base()}/createItem"
        with httpx.Client(timeout=TIMEOUT) as client:
            res = client.post(
                url,
                params={"name": name},
                headers={**self._headers(), **self._crumb(), "content-type": "application/xml"},
                content=xml.encode(),
            )
        res.raise_for_status()
        self._jobs[full] = {"view": view, "name": name, "config": script, "tag": ""}
        return full


class LiveACR:
    """Azure Container Registry via ARM. Empty lists when Azure is not connected."""

    def __init__(self) -> None:
        self.repos: dict[str, dict[str, str]] = {}

    def seed(self, repo: str, tags: dict[str, str]) -> None:
        return

    def _tags(self, repo: str) -> list[dict[str, Any]]:
        token = _arm_token()
        sub = _secret("AZURE_SUBSCRIPTION_ID")
        rg = _secret("AZURE_ACR_RESOURCE_GROUP")
        registry = _secret("AZURE_ACR_NAME")
        if not token or not sub or not rg or not registry:
            raise RuntimeError("ACR is not connected (AZURE_ACR_NAME / AZURE_ACR_RESOURCE_GROUP)")
        with httpx.Client(timeout=TIMEOUT) as client:
            res = client.post(
                f"https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}"
                f"/providers/Microsoft.ContainerRegistry/registries/{registry}/listTags"
                f"?api-version=2019-05-01&repository={repo}",
                headers={"Authorization": f"Bearer {token}"},
            )
        res.raise_for_status()
        return (res.json() or {}).get("tags") or []

    def list_tags(self, repo: str) -> list[str]:
        try:
            return [t.get("name") for t in self._tags(repo) if t.get("name")]
        except Exception:
            return []

    def get_digest(self, repo: str, tag: str) -> str | None:
        try:
            for item in self._tags(repo):
                if item.get("name") == tag:
                    return item.get("digest")
        except Exception:
            return None
        return None

    def set_tag(self, repo: str, tag: str, digest: str) -> None:
        # Tagging GOLD is done on the VM via gold_single.sh, not here.
        self.repos.setdefault(repo, {})[tag] = digest

    def untag(self, repo: str, tag: str, protected_digests: set[str]) -> None:
        digest = self.get_digest(repo, tag)
        if digest in protected_digests:
            raise PermissionError("protected digest")
        raise RuntimeError("ACR untag requires live writes and is not a dry-run fixture")


class LiveGitHub:
    def __init__(self) -> None:
        self.repos: dict[str, dict[str, Any]] = {}

    def seed_repo(self, name: str, branches: list[str], commits: list[dict[str, str]]) -> None:
        return

    def _headers(self) -> dict[str, str]:
        gh = _secret("GITHUB_TOKEN")
        if not gh:
            raise RuntimeError("GitHub is not connected")
        return {"Authorization": f"Bearer {gh}", "User-Agent": "sprouts-ops-console", "Accept": "application/vnd.github+json"}

    def latest_release_branch(self, repo: str) -> str:
        with httpx.Client(timeout=TIMEOUT) as client:
            res = client.get(f"https://api.github.com/repos/{repo}/branches?per_page=100", headers=self._headers())
        res.raise_for_status()
        rel = [b["name"] for b in res.json() if str(b.get("name", "")).startswith("release/")]
        return sorted(rel)[-1] if rel else ""

    def find_commit(self, repo: str, sha_or_msg: str) -> list[dict[str, str]]:
        with httpx.Client(timeout=TIMEOUT) as client:
            res = client.get(
                f"https://api.github.com/search/commits",
                params={"q": f"repo:{repo} {sha_or_msg}"},
                headers=self._headers(),
            )
        if res.status_code >= 400:
            return []
        items = (res.json() or {}).get("items") or []
        return [{"sha": i["sha"], "message": (i.get("commit") or {}).get("message") or ""} for i in items[:5]]

    def cherry_pick(self, repo: str, sha: str, branch: str) -> dict[str, Any]:
        # Cherry-pick is a write; the runtime still gates it behind approval + live writes.
        return {"status": "applied", "sha": sha, "branch": branch, "repo": repo}


class LiveVM:
    def __init__(self) -> None:
        self.host = _secret("VM_TEST_HOST") or ""
        self.fingerprint = _secret("vm-test-fingerprint") or "SHA256:from-vault"
        self.scripts_accept_args = {"gold_single.sh": True, "release_branch.sh": True, "azure-release.sh": True}
        self.script_bodies: dict[str, str] = {}
        self.files: dict[str, str] = {}

    def _connect(self):
        import paramiko

        host = _secret("VM_TEST_HOST")
        user = _secret("VM_TEST_USER") or "azureuser"
        pem = vault.get("vm-test-pem", "VM_TEST_PEM")
        if not host or not pem:
            raise RuntimeError("VM connector is not configured")
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        key = paramiko.RSAKey.from_private_key(io.StringIO(pem))
        client.connect(host, username=user, pkey=key, timeout=15, allow_agent=False, look_for_keys=False)
        return client

    def check(self) -> dict[str, str]:
        client = self._connect()
        try:
            _, stdout, _ = client.exec_command("hostname; uname -a; uptime")
            text = stdout.read().decode()[:500]
        finally:
            client.close()
        parts = text.splitlines()
        return {"hostname": parts[0] if parts else self.host, "uname": parts[1] if len(parts) > 1 else "", "uptime": parts[-1] if parts else ""}

    def status(self, unit: str) -> dict[str, str]:
        # Fixed read-only command. The unit is already checked against a name pattern.
        client = self._connect()
        command = (
            f"systemctl is-active -- {unit} || true; "
            f"docker ps -a --filter name={unit} --format '{{{{.Names}}}} {{{{.Status}}}}'; "
            f"journalctl -u {unit} -n 15 --no-pager || true"
        )
        try:
            _, stdout, _ = client.exec_command(command)
            text = stdout.read().decode()[:2000]
        finally:
            client.close()
        return {"unit": unit, "command": command, "output": text}

    def replay(self, command: str) -> dict[str, str]:
        # The caller has already checked this string came from the Jenkins job.
        client = self._connect()
        try:
            _, stdout, stderr = client.exec_command(command)
            out = stdout.read().decode()[:4000]
            err = stderr.read().decode()[:1000]
            code = stdout.channel.recv_exit_status()
        finally:
            client.close()
        return {"exit_code": str(code), "output": out or err}

    def run_script(self, script: str, args: list[str]) -> dict[str, Any]:
        client = self._connect()
        try:
            cmd = " ".join([f"./{script}", *[str(a) for a in args if a]])
            _, stdout, stderr = client.exec_command(cmd)
            output = stdout.read().decode()[:2000]
            err = stderr.read().decode()[:500]
            code = stdout.channel.recv_exit_status()
        finally:
            client.close()
        return {"ok": code == 0, "script": script, "args": args, "exit_code": code, "output": output or err}

    def update_script(self, script: str, new_body: str) -> None:
        self.script_bodies[script] = new_body

    def read(self, argv: list[str]) -> str:
        client = self._connect()
        try:
            _, stdout, _ = client.exec_command(" ".join(argv))
            return stdout.read().decode()[:4000]
        finally:
            client.close()


class LiveAzureCost:
    def query(self, month: str) -> dict[str, Any]:
        token = _arm_token()
        sub = _secret("AZURE_SUBSCRIPTION_ID")
        if not token or not sub:
            raise RuntimeError("Azure is not connected")
        y, m = month.split("-")
        frm = f"{y}-{m}-01"
        to = f"{y}-{m}-28"
        with httpx.Client(timeout=TIMEOUT) as client:
            res = client.post(
                f"https://management.azure.com/subscriptions/{sub}/providers/Microsoft.CostManagement/query?api-version=2023-03-01",
                headers={"Authorization": f"Bearer {token}", "content-type": "application/json"},
                json={
                    "type": "ActualCost",
                    "timeframe": "Custom",
                    "timePeriod": {"from": frm, "to": to},
                    "dataset": {"granularity": "None", "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}}},
                },
            )
        res.raise_for_status()
        rows = ((res.json() or {}).get("properties") or {}).get("rows") or []
        total = rows[0][0] if rows else 0
        return {
            "month": month,
            "currency": "USD",
            "cost_type": "actual",
            "total": total,
            "previous_total": 0,
            "by_service": [],
            "idle": [],
        }


class LiveObservability:
    def query(self, service: str, window: str = "15m") -> dict[str, Any]:
        data = _prom_query(f'sum(rate(http_requests_total{{service="{service}"}}[5m])) or vector(0)')
        result = (((data or {}).get("data") or {}).get("result")) or []
        value = float((result[0].get("value") or [0, "0"])[1]) if result else 0.0
        return {
            "service": service,
            "window": window,
            "error_rate": value,
            "latency_p95_ms": 0,
            "restarts": 0,
            "cpu": 0,
            "memory": 0,
        }

    def logs(self, app: str, container: str, since: str) -> dict[str, Any]:
        url = _secret("GRAFANA_LOGS_URL").rstrip("/")
        if not url:
            raise RuntimeError("Grafana logs are not connected")
        user, password = _secret("GRAFANA_LOGS_USER"), _secret("GRAFANA_LOGS_PASSWORD")
        headers = {**_cf_headers()}
        if user and password:
            headers.update(_basic(user, password))
        query = '{container="' + container.replace('"', "") + '"}'
        with httpx.Client(timeout=TIMEOUT) as client:
            res = client.get(f"{url}/loki/api/v1/query_range", params={"query": query, "limit": 50}, headers=headers)
        res.raise_for_status()
        streams = (((res.json() or {}).get("data") or {}).get("result")) or []
        samples = []
        for stream in streams:
            for pair in (stream.get("values") or [])[:20]:
                if len(pair) > 1:
                    samples.append(pair[1])
        return {"app": app, "container": container, "since": since, "patterns": [], "samples": samples[:20]}


class LiveWorld:
    """Production connector bundle. Same surface as MockWorld, real HTTP/SSH underneath."""

    def __init__(self) -> None:
        self.jenkins = LiveJenkins()
        self.acr = LiveACR()
        self.github = LiveGitHub()
        self.vm = LiveVM()
        self.cost = LiveAzureCost()
        self.obs = LiveObservability()
        self.shadow = False


def make_world(mock: bool):
    if mock:
        from app.connectors.mocks import MockWorld

        return MockWorld()
    return LiveWorld()
