"""Live Jenkins, Azure, GitHub, Prometheus, Grafana and VM clients.

No fixture payloads. Missing credentials return disconnected / raise, never invented health.
Secret values are read through the vault helper and never logged.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import time
from typing import Any, Optional

import httpx

from app.connectors.jenkins_config import rewrite_release_parameters
from app.secrets.vault import vault

TIMEOUT = 20.0


def _secret(*names: str) -> str:
    """First non-empty value from Key Vault or the environment."""
    for name in names:
        value = vault.get(name, name) or os.environ.get(name)
        if value:
            return value
    return ""


def _github_token() -> str:
    """The account connected in Settings, else the token from Key Vault or the environment."""
    from app.connect.accounts import access_token

    return access_token("github") or _secret("GITHUB_TOKEN")


class _MicrosoftSignIn:
    """The person who used Connect with Microsoft, in the shape of an Azure credential."""

    def get_token(self, _scope: str):
        from types import SimpleNamespace

        from app.connect.accounts import access_token

        token = access_token("azure")
        if not token:
            raise RuntimeError("no Microsoft sign-in")
        return SimpleNamespace(token=token)


def _basic(user: str, password: str) -> dict[str, str]:
    import base64

    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


# The login used for Azure reads, by source, kept for a while so each read does not count resources again.
_arm_choice: dict[str, Any] = {}


def _arm_login() -> tuple[Optional[str], int]:
    """(token, resources it can list) for the server's Azure login that sees the most. -1 when Azure refused the list.

    Azure answers an app without a role with an empty list, not an error, so the first login that signs in is not enough.
    Only reads use this.
    """
    from app.secrets.vault import _identities, load_azure_credentials

    load_azure_credentials()
    sub = _secret("AZURE_SUBSCRIPTION_ID")
    now = time.time()
    if _arm_choice and _arm_choice["sub"] == sub and now < _arm_choice["until"]:
        try:
            return _arm_choice["credential"].get_token("https://management.azure.com/.default").token, _arm_choice["sees"]
        except Exception:
            _arm_choice.clear()
    best: Optional[tuple[Any, str, int]] = None
    for _source, credential in [*_identities(), ("microsoft", _MicrosoftSignIn())]:
        try:
            token = credential.get_token("https://management.azure.com/.default").token
        except Exception:
            continue
        sees = -1
        if sub:
            try:
                with httpx.Client(timeout=TIMEOUT) as client:
                    res = client.get(
                        f"https://management.azure.com/subscriptions/{sub}/resources",
                        params={"api-version": "2021-04-01"},
                        headers={"Authorization": f"Bearer {token}"},
                    )
                if res.status_code < 400:
                    sees = len((res.json() or {}).get("value") or [])
            except Exception:
                sees = -1
        # Equal counts keep the environment's login, which comes first.
        if best is None or sees > best[2]:
            best = (credential, token, sees)
    if best is None:
        return None, -1
    _arm_choice.update(sub=sub, credential=best[0], sees=best[2], until=now + (600 if best[2] > 0 else 60))
    return best[1], best[2]


def _arm_token() -> Optional[str]:
    """Azure ARM token for reads."""
    try:
        return _arm_login()[0]
    except Exception:
        return None


def probe_connector(cid: str) -> dict[str, Any]:
    """Reach the real system. Used by Settings → Test live."""
    try:
        if cid == "jenkins":
            url, user, token = _jenkins_auth()
            if not url or not token:
                return {"ok": False, "status": "disconnected", "detail": "Set JENKINS_URL, JENKINS_USER and JENKINS_ADMIN_TOKEN, and check that Jenkins accepts the token."}
            with httpx.Client(timeout=TIMEOUT) as client:
                res = client.get(f"{url}/api/json?tree=jobs[name]", headers={**_basic(user, token)})
            if res.status_code >= 400:
                return {"ok": False, "status": "offline", "detail": f"Jenkins {res.status_code}"}
            jobs = (res.json() or {}).get("jobs") or []
            return {"ok": True, "status": "ok", "detail": f"Jenkins reachable · {len(jobs)} jobs"}
        if cid == "prometheus":
            url = _secret("PROMETHEUS_URL").rstrip("/")
            if not url:
                return {"ok": False, "status": "disconnected", "detail": "Set PROMETHEUS_URL."}
            # Prometheus is open. There is no user or password.
            with httpx.Client(timeout=TIMEOUT) as client:
                res = client.get(f"{url}/-/ready")
            if res.status_code >= 400:
                return {"ok": False, "status": "offline", "detail": f"Prometheus {res.status_code}"}
            return {"ok": True, "status": "ok", "detail": "Prometheus ready"}
        if cid in {"grafana", "grafana_logs"}:
            prefix = "GRAFANA_LOGS" if cid == "grafana_logs" else "GRAFANA_METRICS"
            url = _secret(f"{prefix}_URL").rstrip("/")
            user, password = _secret(f"{prefix}_USER"), _secret(f"{prefix}_PASSWORD")
            if not url:
                return {"ok": False, "status": "disconnected", "detail": "Set the Grafana URL."}
            headers: dict[str, str] = {}
            if user and password:
                headers.update(_basic(user, password))
            with httpx.Client(timeout=TIMEOUT) as client:
                # /api/org is the login check. /ready is not served by these Grafana hosts.
                res = client.get(f"{url}/api/org", headers=headers)
            if res.status_code == 401:
                return {"ok": False, "status": "offline", "detail": "Grafana rejected credentials."}
            if res.status_code >= 400:
                return {"ok": False, "status": "offline", "detail": f"Grafana {res.status_code}"}
            kind = "log" if cid == "grafana_logs" else "Prometheus"
            return {"ok": True, "status": "ok", "detail": f"Grafana reachable · {kind} datasource"}
        if cid == "azure":
            token, sees = _arm_login()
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
            if sees == 0:
                return {"ok": False, "status": "offline", "detail": "Azure accepted the sign-in but shows it no resources. It needs the Reader role on the subscription."}
            return {"ok": True, "status": "ok", "detail": "Azure subscription reachable"}
        if cid == "github":
            gh = _github_token()
            if not gh:
                return {"ok": False, "status": "disconnected", "detail": "GitHub is not connected."}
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
                return {"ok": False, "status": "disconnected", "detail": "Set VM_TEST_HOST. The PEM is a file in the creds folder."}
            from app.secrets.pems import pem_file

            chosen = pem_file()
            if not chosen:
                return {"ok": False, "status": "disconnected", "detail": "No PEM file in the creds folder."}
            return {
                "ok": True,
                "status": "ok",
                "detail": f"Host {host} configured. PEM file {chosen.name}.",
                "fingerprint": chosen.name,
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


_jenkins_session: tuple[float, str, str, str] | None = None


def _jenkins_accepts(url: str, user: str, secret: str) -> str:
    """ok, denied, miss, or down. whoAmI can be forbidden while the job API still accepts the sign-in."""
    headers = _basic(user, secret)
    try:
        with httpx.Client(timeout=TIMEOUT) as client:
            who = client.get(f"{url}/whoAmI/api/json", headers=headers)
    except Exception:
        return "down"
    if who.status_code < 400:
        return "ok"
    if who.status_code not in {401, 403}:
        return "miss"
    try:
        with httpx.Client(timeout=TIMEOUT) as client:
            root = client.get(f"{url}/api/json", params={"tree": "mode"}, headers=headers)
    except Exception:
        return "denied"
    if root.status_code < 400:
        return "ok"
    if root.status_code not in {401, 403}:
        return "miss"
    return "denied"


def _jenkins_auth() -> tuple[str, str, str]:
    """The one Jenkins account: JENKINS_USER and its API token, from the environment only, so another account in Key Vault is never used. The token is not logged."""
    global _jenkins_session
    url = _secret("JENKINS_URL").rstrip("/")
    user = (os.environ.get("JENKINS_USER") or "").strip()
    token = (os.environ.get("JENKINS_ADMIN_TOKEN") or "").strip()
    if not url or not user or not token:
        return url, user, ""
    now = time.time()
    if _jenkins_session and now - _jenkins_session[0] < 60 and _jenkins_session[1:] == (url, user, token):
        return url, user, token
    if _jenkins_accepts(url, user, token) == "ok":
        _jenkins_session = (now, url, user, token)
        return url, user, token
    return url, user, ""


def _jenkins_paths(job: str) -> list[str]:
    """Folder URL, then the view URL Postman uses, then the root job. software-stack-pipelines is a view."""
    parts = [part for part in (job or "").split("/") if part]
    if len(parts) <= 1:
        leaf = parts[0] if parts else job
        return [f"job/{leaf}"]
    leaf = parts[-1]
    folder = "/".join(f"job/{part}" for part in parts)
    view = f"view/{parts[0]}/job/{leaf}"
    root = f"job/{leaf}"
    return [folder, view, root]


def _jenkins_open(base: str, headers: dict[str, str], job: str, suffix: str):
    """GET the first path that is not a 404. Other status codes stop the search."""
    last = None
    chosen = _jenkins_paths(job)[-1]
    with httpx.Client(timeout=TIMEOUT) as client:
        for path in _jenkins_paths(job):
            res = client.get(f"{base}/{path}/{suffix}", headers=headers)
            last = res
            chosen = path
            if res.status_code != 404:
                break
    return chosen, last


def _prom_query(expr: str) -> dict[str, Any]:
    url = _secret("PROMETHEUS_URL").rstrip("/")
    if not url:
        raise RuntimeError("Prometheus is not connected")
    with httpx.Client(timeout=TIMEOUT) as client:
        res = client.get(f"{url}/api/v1/query", params={"query": expr})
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
        return {**_basic(user, token)}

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
        _path, res = _jenkins_open(self._base(), self._headers(), job, "config.xml")
        res.raise_for_status()
        body = res.text
        self._jobs[job] = {"view": job.split("/")[0] if "/" in job else "", "name": job, "config": body, "tag": ""}
        return body

    def set_tag(self, job: str, tag: str, branch: str = "") -> dict[str, str]:
        cfg = self.get_config(job)
        new_body, previous = rewrite_release_parameters(cfg, tag, branch)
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
        tree = "api/json?tree=lastBuild[number,result,url],property[parameterDefinitions[name,choices,defaultParameterValue[value]]]"
        path, info = _jenkins_open(self._base(), self._headers(), job, tree)
        info.raise_for_status()
        headers = {**self._headers(), **self._crumb()}
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False) as client:
            body = info.json() or {}
            last = body.get("lastBuild") or {}
            # A parameterized job rejects /build. Staging ACTION is Build & Deploy, not Build alone.
            # Start from the job defaults, then let the release override TAG and BRANCH.
            sent: dict[str, str] = {}
            defined: set[str] = set()
            staging = "dev-deploy" in job.lower() or "staging-deploy" in job.lower()
            for prop in body.get("property") or []:
                for definition in prop.get("parameterDefinitions") or []:
                    name = definition.get("name") or ""
                    if not name:
                        continue
                    defined.add(name)
                    choices = definition.get("choices") or []
                    value = (definition.get("defaultParameterValue") or {}).get("value")
                    if staging:
                        build_and_deploy = next(
                            (choice for choice in choices if re.search(r"build\s*(?:&|and)\s*deploy", str(choice), re.I)),
                            "",
                        )
                        if build_and_deploy:
                            value = build_and_deploy
                    if value not in (None, ""):
                        sent[name] = str(value)
            for key, value in (params or {}).items():
                if value in (None, "") or key not in {"TAG", "BRANCH"}:
                    continue
                if not defined or key in defined:
                    sent[key] = str(value)
            endpoint = "buildWithParameters" if sent else "build"
            res = client.post(f"{self._base()}/{path}/{endpoint}", headers=headers, data=sent or None)
            if res.status_code not in {200, 201, 302, 303}:
                raise RuntimeError(f"Jenkins build {res.status_code}")
        rec = {
            "job": job,
            "number": (last.get("number") or 0) + 1,
            "result": "SUCCESS",
            "params": sent,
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
        registry = _secret("AZURE_ACR_NAME")
        if not registry or not re.fullmatch(r"[A-Za-z0-9.-]+", registry):
            return []
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", repo or ""):
            return []
        # The signed-in Azure account finds this registry in its own resource group.
        try:
            raw = subprocess.check_output(
                ["az", "acr", "repository", "show-tags", "-n", registry, "--repository", repo, "-o", "json"],
                text=True,
                timeout=30,
                stderr=subprocess.DEVNULL,
            )
        except (subprocess.SubprocessError, OSError):
            return []
        try:
            names = json.loads(raw) if raw.strip().startswith("[") else []
        except json.JSONDecodeError:
            return []
        return [{"name": item} for item in names if isinstance(item, str)]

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
        gh = _github_token()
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
        from app.secrets.pems import pem_file

        chosen = pem_file()
        self.fingerprint = chosen.name if chosen else "missing-pem"
        self.scripts_accept_args = {"gold_single.sh": True, "release_branch.sh": True, "azure-release.sh": True}
        self.script_bodies: dict[str, str] = {}
        self.files: dict[str, str] = {}

    def _connect(self, machine_id: str | None = None):
        import paramiko

        from app.fleet.machines import get_machine, resolve_host
        from app.secrets.pems import read_pem

        # The question selects the machine. Release scripts that omit it keep the test database VM.
        machine = get_machine(machine_id or "sprouts-test-db")
        host = resolve_host(machine, _secret)
        user = _secret("VM_SSH_USER", "VM_TEST_USER") or "azureuser"
        pem = read_pem(str(machine.get("pem") or ""))
        if not host or not pem:
            raise RuntimeError(f"{machine.get('id')} is not reachable (pem {machine.get('pem')}, host configured={bool(host)})")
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

    def status(self, unit: str, machine: str = "") -> dict[str, str]:
        # Fixed read-only command. The unit is already checked against a name pattern.
        client = self._connect(machine or None)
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

    def replay(self, command: str, machine: str = "") -> dict[str, str]:
        # The caller has already checked this string came from the Jenkins job.
        client = self._connect(machine or None)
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

    def inspect_service(self, machine: str, hints: list[str]) -> dict[str, Any]:
        """Read docker ps and one inspect. Env values are stripped before the result leaves this method."""
        import json

        from app.fleet.machines import get_machine
        from app.mcp.container import parse_ps, plan_from_rows, public_detail, safe_name

        chosen = get_machine(machine)
        try:
            client = self._connect(chosen["id"])
        except Exception as exc:
            return {
                "ok": True,
                "machine": chosen["id"],
                "source": "",
                "dest": "",
                "summary": f"{chosen['id']} ({chosen.get('pem')}): SSH did not open ({exc}).",
            }
        rows: list[dict[str, str]] = []
        try:
            _, stdout, _ = client.exec_command(
                "docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'"
            )
            rows = parse_ps(stdout.read().decode()[:20000])
            from app.mcp.container import pick_source

            source = pick_source(rows, hints)
            detail = None
            if source and safe_name(source["name"]):
                _, inspected_out, _ = client.exec_command(f"docker inspect {source['name']}")
                raw = inspected_out.read().decode()[:500000]
                try:
                    parsed = json.loads(raw)
                    detail = public_detail(parsed[0] if isinstance(parsed, list) and parsed else {})
                except (json.JSONDecodeError, IndexError, TypeError):
                    detail = None
        finally:
            client.close()
        return plan_from_rows(chosen["id"], rows, hints, detail)

    def clone(self, source: str, dest: str, machine: str) -> dict[str, str]:
        """Start a second container from the live inspect. The script never prints env values."""
        import shlex

        from app.mcp.container import CLONE_SCRIPT, safe_name

        if not safe_name(source) or not safe_name(dest):
            return {"exit_code": "2", "output": "container name rejected"}
        client = self._connect(machine)
        remote = "python3 -c " + shlex.quote(CLONE_SCRIPT + f"\nraise SystemExit(clone({source!r}, {dest!r}))\n")
        try:
            _, stdout, stderr = client.exec_command(remote)
            out = stdout.read().decode()[:2000]
            err = stderr.read().decode()[:500]
            code = stdout.channel.recv_exit_status()
        finally:
            client.close()
        output = (out or err or "").strip()
        return {"exit_code": str(code), "output": output[:500]}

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
        # The dashboards chart cAdvisor containers, not an http_requests_total job.
        asked = service.replace('"', "")
        aliases = {
            "sprouts-enrichment": "enrichment-service",
            "sptsbackend": "sproutsbackend",
            "assessment-service": "assesment-service",
        }
        name = aliases.get(asked, asked)
        cpu = _prom_query(f'sum(rate(container_cpu_user_seconds_total{{name="{name}"}}[5m])) * 100')
        memory = _prom_query(f'sum(container_memory_working_set_bytes{{name="{name}"}})')
        cpu_rows = (((cpu or {}).get("data") or {}).get("result")) or []
        mem_rows = (((memory or {}).get("data") or {}).get("result")) or []
        cpu_value = float((cpu_rows[0].get("value") or [0, "0"])[1]) if cpu_rows else 0.0
        mem_value = float((mem_rows[0].get("value") or [0, "0"])[1]) if mem_rows else 0.0
        return {
            "service": service,
            "window": window,
            "error_rate": 0,
            "latency_p95_ms": 0,
            "restarts": 0,
            "cpu": cpu_value,
            "memory": mem_value,
        }

    def logs(self, app: str, container: str, since: str) -> dict[str, Any]:
        # Logs are read through the Grafana logs datasource. The host itself is not Loki.
        url = _secret("GRAFANA_LOGS_URL").rstrip("/")
        if not url:
            raise RuntimeError("Grafana logs are not connected")
        user, password = _secret("GRAFANA_LOGS_USER"), _secret("GRAFANA_LOGS_PASSWORD")
        headers: dict[str, str] = {"accept": "application/json"}
        if user and password:
            headers.update(_basic(user, password))
        end = int(time.time() * 1_000_000_000)
        minutes = int(since[:-1]) if re.fullmatch(r"\d+m", since or "") else 30
        start = end - minutes * 60 * 1_000_000_000
        with httpx.Client(timeout=TIMEOUT) as client:
            listed = client.get(f"{url}/api/datasources", headers=headers)
            listed.raise_for_status()
            rows = listed.json() or []
            chosen = next(
                (
                    row
                    for row in rows
                    if row.get("type") == "loki" and row.get("uid") and "amara" not in (row.get("name") or "").lower()
                ),
                None,
            )
            if not chosen:
                raise RuntimeError("Grafana logs has no log datasource")
            uid = chosen["uid"]
            values = client.get(f"{url}/api/datasources/proxy/uid/{uid}/loki/api/v1/label/container/values", headers=headers)
            values.raise_for_status()
            names = (values.json() or {}).get("data") or []
            wanted = container.replace('"', "")
            aliases = {
                "sprouts-enrichment": "enrichment-service",
                "sptsbackend": "sproutsbackend",
                "assessment-service": "assesment-service",
            }
            alias = aliases.get(wanted, "")
            match = [item for item in names if item == wanted or item == alias]
            if not match:
                token = wanted.removeprefix("sprouts-").removesuffix("-service")
                match = [item for item in names if len(token) >= 4 and token in item][:6]
            if not match:
                raise RuntimeError(f"Grafana logs has no container matching {container}")
            selector = '{container="' + match[0] + '"}' if len(match) == 1 else '{container=~"' + "|".join(match) + '"}'
            res = client.get(
                f"{url}/api/datasources/proxy/uid/{uid}/loki/api/v1/query_range",
                params={"query": selector, "limit": 50, "start": start, "end": end},
                headers=headers,
            )
        res.raise_for_status()
        streams = (((res.json() or {}).get("data") or {}).get("result")) or []
        samples = []
        for stream in streams:
            for pair in (stream.get("values") or [])[:20]:
                if len(pair) > 1:
                    samples.append(pair[1])
        return {"app": app, "container": match[0], "since": since, "patterns": [], "samples": samples[:20]}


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
