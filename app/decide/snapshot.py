"""The planner's view of everything that exists, as one compact document with a stable id per target.

Built from lists the decision service already keeps warm (Jenkins jobs, Grafana datasources, Azure groups,
config machines, running services) plus the console's Fleet inventory (Azure VM size and power, tailnet
peers). Each target has an id such as ``machine:dgx-1`` or ``service:qwen36-prod``; the planner cites ids
and code checks every cited id exists here before a plan is accepted.
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Optional

import httpx

from app.decide.providers import Providers
from app.registry.schema import ServiceRegistry

SNAPSHOT_SECONDS = 90.0
_lock = threading.Lock()
_console: dict[str, Any] = {"at": 0.0, "body": None, "loading": False}


def _read_console() -> Optional[dict[str, Any]]:
    """Fleet inventory and grouped servers from the console's internal route. None when it does not answer."""
    token = os.environ.get("OPS_INTERNAL_TOKEN", "")
    if not token:
        return None
    base = (os.environ.get("CONSOLE_INTERNAL_URL") or os.environ.get("CONSOLE_URL") or "http://127.0.0.1:3847").rstrip("/")
    try:
        with httpx.Client(timeout=25.0) as client:
            res = client.get(f"{base}/api/v1/internal/snapshot", headers={"x-ops-token": token})
        return res.json() if res.status_code < 400 else None
    except Exception:
        return None


def console_inventory(wait: bool = False) -> Optional[dict[str, Any]]:
    """Cached for SNAPSHOT_SECONDS. A stale copy is served while one background refresh runs."""
    now = time.time()
    with _lock:
        body, age, loading = _console["body"], now - _console["at"], _console["loading"]
        refresh = age > SNAPSHOT_SECONDS and not loading
        if refresh:
            _console["loading"] = True

    def load() -> None:
        found = _read_console()
        with _lock:
            if found is not None:
                _console["body"], _console["at"] = found, time.time()
            _console["loading"] = False

    if refresh:
        if body is None or wait:
            load()
            with _lock:
                return _console["body"]
        threading.Thread(target=load, daemon=True, name="snapshot-console").start()
    return body


def set_console_inventory(body: Optional[dict[str, Any]]) -> None:
    """Tests: pin the console part of the snapshot."""
    with _lock:
        _console["body"], _console["at"], _console["loading"] = body, (time.time() + 10**6 if body is not None else 0.0), False


def build_snapshot(
    providers: Providers,
    registry: ServiceRegistry,
    context: dict[str, Any],
    console: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Everything a question can be about, with ids. Lists that could not be read say so instead of being empty."""
    errors: dict[str, str] = {}

    def listing(name: str, read) -> list[Any]:
        try:
            got = read()
        except Exception as exc:
            errors[name] = type(exc).__name__
            return []
        if got.error:
            errors[name] = got.error[:120]
        return list(got.items or [])

    jobs = listing("jenkins", providers.jobs)
    datasources = listing("grafana", providers.grafana)
    groups = listing("azure_groups", providers.groups)
    config_machines = listing("machines", providers.fleet)
    live = listing("prometheus", providers.services)

    machines: dict[str, dict[str, Any]] = {}
    for m in config_machines:
        mid = str(m.get("id") or "")
        if mid:
            machines[mid] = {
                "env": m.get("env") or next((t for t in m.get("tags") or [] if t in {"prod", "test"}), ""),
                "role": m.get("role") or "",
                "aliases": [str(h) for h in m.get("host_hints") or []][:4],
                "keyless": bool(m.get("keyless")),
            }
    for m in (console or {}).get("machines") or []:
        mid = str(m.get("id") or "")
        if not mid:
            continue
        row = machines.setdefault(mid, {"env": m.get("env") or "", "role": m.get("role") or "", "aliases": []})
        row["configured"] = bool(m.get("configured"))
        row["key"] = m.get("key") or ""
        if m.get("azure"):
            az = m["azure"]
            row["azure"] = {k: az.get(k) for k in ("name", "group", "size", "power", "ip", "public_ip") if az.get(k)}
        if m.get("tailnet"):
            tn = m["tailnet"]
            row["tailnet"] = {"name": tn.get("name"), "ip": tn.get("ip"), "online": tn.get("online")}
            if tn.get("name") and tn["name"] not in row["aliases"] and tn["name"] != mid:
                row["aliases"].append(tn["name"])
    for entry in (console or {}).get("servers") or []:
        for mid, row in machines.items():
            names = {mid, *row.get("aliases", [])}
            if entry.get("id") in names or set(entry.get("aliases") or []) & names:
                row["prometheus_instance"] = entry.get("id") if entry.get("metrics") else None

    hosts: dict[str, list[str]] = {}
    for svc in live:
        for host in svc.get("hosts") or []:
            hosts.setdefault(str(host), []).append(str(svc.get("name")))

    turns = [
        {"role": t.get("role"), "text": str(t.get("text") or "")[:3000]}
        for t in (context.get("turns") or [])[-6:]
        if t.get("text")
    ]
    bindings = {k: (v or {}).get("value") for k, v in (context.get("bindings") or {}).items() if v and v.get("value")}

    snap = {
        "machines": {f"machine:{k}": v for k, v in sorted(machines.items())},
        "prometheus_hosts": {f"host:{h}": sorted(names) for h, names in sorted(hosts.items())},
        "running_services": {
            f"service:{s['name']}": {"hosts": s.get("hosts") or [], "loki_logs": bool(s.get("logs"))} for s in live
        },
        "registry_services": {
            f"service:{s.name}": {
                "aliases": s.aliases[:4],
                "loki": s.logs.container or "",
                "prod_jobs": s.prod_deploy_jobs[:4],
                "staging_job": s.staging_deploy_job,
                "acr_repo": s.acr_repo,
            }
            for s in registry.services.values()
        },
        "azure_groups": {f"group:{g.get('name')}": len(g.get("resources") or []) for g in groups},
        "datasources": {f"datasource:{d.get('name')}": d.get("type") for d in datasources},
        "jenkins_jobs": [f"job:{j}" for j in jobs],
        "metrics": "Prometheus keeps about 16 days of container_* (cAdvisor) and node_* (node-exporter) series per host.",
        "aws": _aws_part(errors),
        "chat": {"bindings": bindings, "recent_turns": turns},
        "unreadable": errors,
    }
    return snap


def _aws_part(errors: dict[str, str]) -> dict[str, Any]:
    """Hosted zones (zone:<name>), EC2 instances and S3 buckets when AWS is connected."""
    try:
        from app.connectors.aws import inventory

        inv = inventory()
    except Exception as exc:
        errors["aws"] = type(exc).__name__
        return {"connected": False}
    if inv is None:
        return {"connected": False, "note": "AWS is not connected (Settings, Sources, AWS). Say so when a question needs it."}
    ids = inv.get("zone_ids") or {}
    return {
        "connected": True,
        "regions_scanned": inv.get("regions") or [],
        "zones": {f"zone:{z}": f"route53 hosted zone {ids.get(z, '')}".strip() for z in inv.get("zones") or []},
        "ec2": inv.get("instances") or [],
        "s3_buckets": inv.get("buckets") or [],
        "ses_identities": inv.get("ses_identities") or [],
        "resources": inv.get("other") or {},
        "counts_by_region": inv.get("counts") or {},
        "reads_denied": inv.get("denied") or [],
    }


def snapshot_ids(snap: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    ids.update(((snap.get("aws") or {}).get("zones") or {}).keys())
    for key in ("machines", "prometheus_hosts", "running_services", "registry_services", "azure_groups", "datasources"):
        ids.update((snap.get(key) or {}).keys())
    ids.update(snap.get("jenkins_jobs") or [])
    return ids


def to_prompt(snap: dict[str, Any], limit_chars: int = 45000) -> str:
    """Compact JSON for the model, about 12k tokens at most. Jenkins jobs are trimmed last."""
    text = json.dumps(snap, separators=(",", ":"), default=str)
    if len(text) <= limit_chars:
        return text
    jobs = list(snap.get("jenkins_jobs") or [])
    trimmed = dict(snap)
    while jobs and len(text) > limit_chars:
        jobs = jobs[: int(len(jobs) * 0.8)]
        trimmed["jenkins_jobs"] = jobs + [f"... {len(snap['jenkins_jobs']) - len(jobs)} more jobs not shown"]
        text = json.dumps(trimmed, separators=(",", ":"), default=str)
    return text[:limit_chars]
