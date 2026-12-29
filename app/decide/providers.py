"""Live lists the decision reads before it scores: Jenkins jobs, ACR tags, Grafana datasources, Azure groups, machines,
and the services actually running (Prometheus containers, with the hosts they run on).

Every list is cached for a minute and can be swapped for a fake in tests. A list that cannot be read
records its error, and the decision turns that error into a reply instead of a guess.
"""

from __future__ import annotations

import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

import httpx

CACHE_SECONDS = 60.0
# A list older than CACHE_SECONDS is still served (and refreshed in the background) until it is this old.
STALE_SECONDS = 600.0
TIMEOUT = 15.0


@dataclass
class Listing:
    items: list[Any]
    error: str = ""
    stale: bool = False  # served from the last good read while the system did not answer


class _Cache:
    """Per-list cache. Fresh hits are instant; a stale hit is served while one background refresh runs;
    a failed read falls back to the last good list (marked stale) so a short outage does not stop a decision."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, tuple[float, Listing]] = {}
        self._good: dict[str, tuple[float, Listing]] = {}
        self._loading: set[str] = set()

    def _load(self, key: str, load: Callable[[], list[Any]]) -> Listing:
        now = time.time()
        try:
            listing = Listing(list(load()))
        except Exception as exc:  # the system did not answer; never invent a list
            error = f"{type(exc).__name__}: {exc}"[:300]
            with self._lock:
                good = self._good.get(key)
            if good and now - good[0] < STALE_SECONDS:
                listing = Listing(list(good[1].items), error, stale=True)
            else:
                listing = Listing([], error)
        with self._lock:
            # Errors are cached for a few seconds only, so a recovered system is read again quickly.
            self._data[key] = (now if not listing.error else now - CACHE_SECONDS + 5, listing)
            if not listing.error:
                self._good[key] = (now, listing)
            self._loading.discard(key)
        return listing

    def get(self, key: str, load: Callable[[], list[Any]]) -> Listing:
        now = time.time()
        with self._lock:
            hit = self._data.get(key)
            if hit and now - hit[0] < CACHE_SECONDS:
                return hit[1]
            good = self._good.get(key)
            refresh = bool(good and now - good[0] < STALE_SECONDS and key not in self._loading)
            if refresh:
                self._loading.add(key)
        if refresh and good:
            threading.Thread(target=self._load, args=(key, load), daemon=True, name=f"cache-{key}").start()
            return good[1]
        return self._load(key, load)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._good.clear()


@dataclass
class Providers:
    jenkins_jobs: Callable[[], list[str]]
    acr_tags: Callable[[str], list[str]]
    datasources: Callable[[], list[dict[str, Any]]]
    datasource_ok: Callable[[str], bool]
    azure_groups: Callable[[], list[dict[str, Any]]]
    machines: Callable[[], list[dict[str, Any]]]
    live_services: Callable[[], list[dict[str, Any]]] = field(default=lambda: [])
    cache: _Cache = field(default_factory=_Cache)

    def jobs(self) -> Listing:
        return self.cache.get("jobs", self.jenkins_jobs)

    def tags(self, repo: str) -> Listing:
        return self.cache.get(f"tags:{repo}", lambda: self.acr_tags(repo))

    def grafana(self) -> Listing:
        return self.cache.get("datasources", self.datasources)

    def groups(self) -> Listing:
        return self.cache.get("groups", self.azure_groups)

    def fleet(self) -> Listing:
        return self.cache.get("machines", self.machines)

    def services(self) -> Listing:
        """Services running now: [{name, hosts: [instance...], logs: bool}], from Prometheus (and Loki labels)."""
        return self.cache.get("live_services", self.live_services)

    def prefetch(self, repos: Optional[list[str]] = None, wait: float = 0.0) -> None:
        """Read every list at once instead of one after another. With wait, block up to that many seconds."""
        tasks: list[Callable[[], Listing]] = [self.jobs, self.grafana, self.groups, self.fleet, self.services]
        tasks += [(lambda r=repo: self.tags(r)) for repo in (repos or [])]
        threads = [threading.Thread(target=task, daemon=True) for task in tasks]
        for thread in threads:
            thread.start()
        if wait:
            deadline = time.time() + wait
            for thread in threads:
                thread.join(max(0.0, deadline - time.time()))


def start_warmer(providers: "Providers", every: float = CACHE_SECONDS - 10) -> threading.Thread:
    """Keep the lists warm so a question never waits on Jenkins, Grafana or Azure to answer."""

    def loop() -> None:
        while True:
            try:
                providers.prefetch()
            except Exception:  # pragma: no cover - a warm-up failure only costs latency
                pass
            time.sleep(max(5.0, every))

    thread = threading.Thread(target=loop, daemon=True, name="decide-warmer")
    thread.start()
    return thread


# Live readers ----------------------------------------------------------------------------------------


def _live_jobs() -> list[str]:
    """Every job, inside folders and views. software-stack-pipelines is a view, production is a folder."""
    from app.connectors.live import _basic, _jenkins_auth

    url, user, secret = _jenkins_auth()
    if not url or not secret:
        raise RuntimeError("Jenkins is not connected")
    headers = _basic(user, secret)
    # Views can sit inside views, so three levels are read.
    views = "views[name,jobs[name],views[name,jobs[name],views[name,jobs[name]]]]"
    tree = f"jobs[name,_class,jobs[name,_class,jobs[name,_class]]],{views}"
    with httpx.Client(timeout=TIMEOUT) as client:
        res = client.get(f"{url}/api/json", params={"tree": tree}, headers=headers)
    res.raise_for_status()
    return job_paths(res.json() or {})


# A job in several views is listed under the first of these, else under the first view that has it.
_VIEW_ORDER = ("software-stack-pipelines", "candidate-platform")


def job_paths(data: dict[str, Any]) -> list[str]:
    """One path per Jenkins job: folder/name, view/name, or the plain name for a job in no view.

    A job of a view also sits at the root of Jenkins. Listing it twice made one pipeline look like two options."""
    names: list[str] = []

    def walk(jobs: list[dict[str, Any]], prefix: str) -> None:
        for job in jobs or []:
            name = job.get("name") or ""
            if not name:
                continue
            full = f"{prefix}/{name}" if prefix else name
            if "Folder" in str(job.get("_class") or "") or job.get("jobs"):
                walk(job.get("jobs") or [], full)
            else:
                names.append(full)

    walk(data.get("jobs") or [], "")
    in_folders = {n.split("/")[-1] for n in names if "/" in n}
    root = {n for n in names if "/" not in n}
    found: dict[str, list[str]] = {}

    def read_views(views: list[dict[str, Any]]) -> None:
        for view in views or []:
            vname = view.get("name") or ""
            if vname and vname.lower() != "all":
                for job in view.get("jobs") or []:
                    leaf = job.get("name") or ""
                    if leaf and (leaf in root or leaf not in in_folders):
                        found.setdefault(leaf, []).append(vname)
            read_views(view.get("views") or [])

    read_views(data.get("views") or [])
    paths = {n for n in names if n not in found}
    for leaf, vnames in found.items():
        view = next((v for v in _VIEW_ORDER if v in vnames), vnames[0])
        paths.add(f"{view}/{leaf}")
    return sorted(paths)


def _live_tags(repo: str) -> list[str]:
    from app.connectors.live import LiveACR

    return LiveACR().list_tags(repo)


def _grafana_headers() -> tuple[str, dict[str, str]]:
    from app.connectors.live import _basic, _secret

    url = _secret("GRAFANA_LOGS_URL", "GRAFANA_URL").rstrip("/")
    if not url:
        raise RuntimeError("Grafana is not connected")
    headers: dict[str, str] = {"accept": "application/json"}
    user, password = _secret("GRAFANA_LOGS_USER", "GRAFANA_USER"), _secret("GRAFANA_LOGS_PASSWORD", "GRAFANA_PASSWORD")
    token = _secret("GRAFANA_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    elif user and password:
        headers.update(_basic(user, password))
    return url, headers


def _live_datasources() -> list[dict[str, Any]]:
    from app.connectors.live import _secret

    rows: list[dict[str, Any]] = []
    try:
        url, headers = _grafana_headers()
        with httpx.Client(timeout=TIMEOUT) as client:
            res = client.get(f"{url}/api/datasources", headers=headers)
        res.raise_for_status()
        for row in res.json() or []:
            rows.append({k: row.get(k) for k in ("uid", "name", "type", "isDefault")})
    except Exception:
        if not _secret("PROMETHEUS_URL"):
            raise
    if _secret("PROMETHEUS_URL"):
        # The console reads metrics from PROMETHEUS_URL itself. A Grafana Prometheus datasource on the logs host
        # may have no URL configured (its health check fails), so the direct one is the metrics source.
        rows = [r for r in rows if str(r.get("type")) != "prometheus"]
        rows.append({"uid": "direct-prometheus", "name": "prometheus", "type": "prometheus", "isDefault": True})
    return rows


def _live_datasource_ok(uid: str) -> bool:
    if uid == "direct-prometheus":
        return True
    url, headers = _grafana_headers()
    with httpx.Client(timeout=TIMEOUT) as client:
        res = client.get(f"{url}/api/datasources/uid/{uid}/health", headers=headers)
    return res.status_code < 400


def _live_groups() -> list[dict[str, Any]]:
    from app.connectors.live import _arm_token, _secret

    token = _arm_token()
    sub = _secret("AZURE_SUBSCRIPTION_ID")
    if not token or not sub:
        raise RuntimeError("Azure is not connected")
    headers = {"Authorization": f"Bearer {token}"}
    base = f"https://management.azure.com/subscriptions/{sub}"
    with httpx.Client(timeout=TIMEOUT) as client:
        res = client.get(f"{base}/resourcegroups", params={"api-version": "2021-04-01"}, headers=headers)
        res.raise_for_status()
        groups = [{"name": g.get("name"), "resources": []} for g in (res.json() or {}).get("value") or []]
        listed = client.get(f"{base}/resources", params={"api-version": "2021-04-01", "$top": 1000}, headers=headers)
        if listed.status_code < 400:
            by_group: dict[str, list[str]] = {}
            for item in (listed.json() or {}).get("value") or []:
                rid = str(item.get("id") or "")
                parts = rid.split("/")
                if "resourceGroups" in parts:
                    gname = parts[parts.index("resourceGroups") + 1].lower()
                    by_group.setdefault(gname, []).append(str(item.get("name") or ""))
            for g in groups:
                g["resources"] = by_group.get(str(g["name"]).lower(), [])
    return groups


# Agents that run on every host. They are not what a person asks about.
_SKIP_CONTAINERS = {"cadvisor", "node-exporter", "promtail"}
_CONTAINER_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,79}$")


def _loki_containers(client: httpx.Client) -> set[str]:
    """Container labels Loki holds logs for (last 6 hours), across every Loki datasource. Empty when unreadable."""
    names: set[str] = set()
    try:
        url, headers = _grafana_headers()
        listed = client.get(f"{url}/api/datasources", headers=headers, timeout=10.0)
        listed.raise_for_status()
        for ds in listed.json() or []:
            if str(ds.get("type") or "").lower() != "loki" or re.search(r"amaara|amara", str(ds.get("name") or ""), re.I):
                continue
            res = client.get(f"{url}/api/datasources/proxy/uid/{ds.get('uid')}/loki/api/v1/label/container/values", headers=headers, timeout=10.0)
            if res.status_code < 400:
                names.update(str(n) for n in (res.json() or {}).get("data") or [])
    except Exception:
        return names
    return names


def _live_services() -> list[dict[str, Any]]:
    from app.connectors.live import _secret

    url = _secret("PROMETHEUS_URL").rstrip("/")
    if not url:
        raise RuntimeError("Prometheus is not connected")
    query = 'max by (name, instance, image) (container_last_seen{name!="",name!="/",name!="POD"})'
    with httpx.Client(timeout=TIMEOUT) as client:
        res = client.get(f"{url}/api/v1/query", params={"query": query})
        res.raise_for_status()
        rows = ((res.json() or {}).get("data") or {}).get("result") or []
        logged = _loki_containers(client)
    hosts: dict[str, set[str]] = {}
    images: dict[str, str] = {}
    for row in rows:
        metric = row.get("metric") or {}
        name, instance = str(metric.get("name") or ""), str(metric.get("instance") or "")
        if not _CONTAINER_NAME.match(name) or name in _SKIP_CONTAINERS:
            continue
        hosts.setdefault(name, set()).add(instance)
        if metric.get("image"):
            images[name] = str(metric["image"])
    return [{"name": name, "hosts": sorted(h for h in found if h), "logs": name in logged, **({"image": images[name]} if name in images else {})} for name, found in sorted(hosts.items())]


def _machines() -> list[dict[str, Any]]:
    from app.fleet.machines import load_machines

    return load_machines()


def live_providers() -> Providers:
    return Providers(_live_jobs, _live_tags, _live_datasources, _live_datasource_ok, _live_groups, _machines, _live_services)


def mock_providers(world: Any = None) -> Providers:
    """Fakes for tests and MOCK_CONNECTORS=true. Jobs and tags come from the mock world when given."""
    from app.registry.schema import load_registry

    registry = load_registry()

    def jobs() -> list[str]:
        names: set[str] = set()
        for svc in registry.services.values():
            names.update(svc.prod_deploy_jobs)
            for job in (svc.staging_deploy_job, svc.patch_build_job, svc.staging_build_job):
                if job:
                    names.add(job)
        if world is not None:
            names.update(getattr(world.jenkins, "jobs", {}).keys())
        return sorted(names)

    def tags(repo: str) -> list[str]:
        if world is not None:
            return world.acr.list_tags(repo)
        return ["0.01.28.05", "0.01.28.06", "0.01.29.01"]

    def datasources() -> list[dict[str, Any]]:
        return [
            {"uid": "loki-prod", "name": "Loki prod", "type": "loki", "isDefault": False},
            {"uid": "loki-test", "name": "Loki test", "type": "loki", "isDefault": False},
            {"uid": "prom", "name": "Prometheus prod", "type": "prometheus", "isDefault": True},
        ]

    def groups() -> list[dict[str, Any]]:
        return [
            {"name": "sprouts-prod-rg", "resources": ["sprouts-prod-app", "sprouts-prod-db"]},
            {"name": "sprouts-test-rg", "resources": ["sprouts-test-app", "sprouts-test-db"]},
        ]

    return Providers(jobs, tags, datasources, lambda uid: True, groups, _machines)


_providers: Optional[Providers] = None


def get_providers() -> Providers:
    global _providers
    if _providers is None:
        mock = os.environ.get("MOCK_CONNECTORS", "").lower() in {"1", "true", "yes"}
        _providers = mock_providers() if mock else live_providers()
    return _providers


def set_providers(providers: Optional[Providers]) -> None:
    global _providers
    _providers = providers
