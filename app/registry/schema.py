"""Service registry (section 17). Job names come from screenshots / discovery, never invented."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from app.config import get_settings


@dataclass
class LokiLabels:
    app: str = ""
    container: str = ""


@dataclass
class Service:
    name: str
    aliases: list[str] = field(default_factory=list)
    github_repo: str = ""
    acr_repo: str = ""
    patch_build_job: str = ""
    staging_build_job: str = ""
    staging_deploy_job: str = ""
    prod_deploy_jobs: list[str] = field(default_factory=list)
    containers: list[str] = field(default_factory=list)
    logs: LokiLabels = field(default_factory=LokiLabels)
    health_url: str = ""
    full_release: bool = True
    confirm: bool = False


@dataclass
class ServiceRegistry:
    services: dict[str, Service]
    endpoints: dict[str, str]
    release_naming: dict[str, str]

    def resolve(self, name: str) -> Service | None:
        key = name.strip().lower()
        for svc in self.services.values():
            aliases = [svc.name.lower(), *[a.lower() for a in svc.aliases]]
            if key in aliases or key == svc.acr_repo.lower():
                return svc
        return None

    def names(self) -> list[str]:
        return sorted(self.services)


def _parse_service(name: str, raw: dict[str, Any]) -> Service:
    logs = raw.get("logs") or {}
    loki = logs.get("loki") or {}
    return Service(
        name=name,
        aliases=list(raw.get("aliases") or []),
        github_repo=raw.get("github_repo") or "",
        acr_repo=raw.get("acr_repo") or "",
        patch_build_job=raw.get("patch_build_job") or "",
        staging_build_job=raw.get("staging_build_job") or "",
        staging_deploy_job=raw.get("staging_deploy_job") or "",
        prod_deploy_jobs=list(raw.get("prod_deploy_jobs") or []),
        containers=list(raw.get("containers") or []),
        logs=LokiLabels(app=loki.get("app") or "", container=loki.get("container") or ""),
        health_url=raw.get("health_url") or "",
        full_release=bool(raw.get("full_release", True)),
        confirm=bool(raw.get("confirm", False)),
    )


_current: tuple[tuple[int, int], ServiceRegistry] | None = None


def current_registry() -> ServiceRegistry:
    """services.yaml as it is now. It is read again only when it changed; a half-saved or broken file keeps the last good one."""
    global _current
    try:
        stat = Path(get_settings().registry_path).stat()
        stamp = (stat.st_mtime_ns, stat.st_size)
        if _current is None or _current[0] != stamp:
            fresh = load_registry()
            if fresh.services or _current is None:
                _current = (stamp, fresh)
    except Exception:
        if _current is None:
            return load_registry()
    return _current[1]


def load_registry(path: str | Path | None = None) -> ServiceRegistry:
    settings = get_settings()
    file = Path(path or settings.registry_path)
    data = yaml.safe_load(file.read_text()) if file.exists() else {}
    services = {k: _parse_service(k, v) for k, v in (data.get("services") or {}).items()}
    return ServiceRegistry(
        services=services,
        endpoints=data.get("endpoints") or {},
        release_naming=data.get("release_naming") or {},
    )
