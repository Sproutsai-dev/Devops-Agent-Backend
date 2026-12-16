"""Fixture connectors for Jenkins, ACR, GitHub, VMs, Prometheus and Loki.

Production credentials are never used in tests (section 25). Shadow mode is the default.
"""

from __future__ import annotations

import hashlib
import time
from copy import deepcopy
from typing import Any


def _digest(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode()).hexdigest()


class MockJenkins:
    def __init__(self) -> None:
        self.jobs: dict[str, dict[str, Any]] = {}
        self.builds: dict[str, list[dict[str, Any]]] = {}
        self.user = "release-agent-staging"

    def seed_job(self, full_name: str, tag: str = "GOLD", script: str | None = None) -> None:
        view, name = full_name.split("/", 1) if "/" in full_name else ("", full_name)
        body = script or f"TAG={tag}\nIMAGE_NAME=sproutsai1.azurecr.io/demo\n# chat webhook left untouched\n"
        self.jobs[full_name] = {"view": view, "name": name, "config": body, "tag": tag}

    def list_jobs(self, view: str) -> list[str]:
        return [k for k, v in self.jobs.items() if v["view"] == view]

    def get_config(self, job: str) -> str:
        return self.jobs[job]["config"]

    def set_tag(self, job: str, tag: str) -> dict[str, str]:
        cfg = self.jobs[job]["config"]
        lines = cfg.splitlines()
        matches = [i for i, line in enumerate(lines) if line.startswith("TAG=")]
        if len(matches) != 1:
            raise ValueError("TAG line count is not 1")
        previous = lines[matches[0]].split("=", 1)[1]
        lines[matches[0]] = f"TAG={tag}"
        self.jobs[job]["config"] = "\n".join(lines) + "\n"
        self.jobs[job]["tag"] = tag
        return {"previous": previous, "tag": tag}

    def build(self, job: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        history = self.builds.setdefault(job, [])
        number = len(history) + 1
        rec = {
            "job": job,
            "number": number,
            "result": "SUCCESS",
            "params": params or {},
            "duration": 12,
            "url": f"https://jenkins.aiflow.net.in/job/{job}/{number}",
        }
        history.append(rec)
        return rec

    def create_job(self, name: str, view: str, script: str) -> str:
        full = f"{view}/{name}"
        self.jobs[full] = {"view": view, "name": name, "config": script, "tag": ""}
        return full


class MockACR:
    def __init__(self) -> None:
        self.repos: dict[str, dict[str, str]] = {}

    def seed(self, repo: str, tags: dict[str, str]) -> None:
        self.repos[repo] = dict(tags)

    def list_tags(self, repo: str) -> list[str]:
        return list(self.repos.get(repo, {}))

    def get_digest(self, repo: str, tag: str) -> str | None:
        return self.repos.get(repo, {}).get(tag)

    def set_tag(self, repo: str, tag: str, digest: str) -> None:
        self.repos.setdefault(repo, {})[tag] = digest

    def untag(self, repo: str, tag: str, protected_digests: set[str]) -> None:
        digest = self.repos.get(repo, {}).get(tag)
        if digest in protected_digests:
            raise PermissionError("protected digest")
        self.repos.get(repo, {}).pop(tag, None)


class MockGitHub:
    def __init__(self) -> None:
        self.repos: dict[str, dict[str, Any]] = {}

    def seed_repo(self, name: str, branches: list[str], commits: list[dict[str, str]]) -> None:
        self.repos[name] = {"branches": set(branches), "commits": commits, "picks": []}

    def latest_release_branch(self, repo: str) -> str:
        rel = [b for b in self.repos[repo]["branches"] if b.startswith("release/")]
        return sorted(rel)[-1] if rel else ""

    def find_commit(self, repo: str, sha_or_msg: str) -> list[dict[str, str]]:
        hits = []
        for c in self.repos[repo]["commits"]:
            if c["sha"].startswith(sha_or_msg) or sha_or_msg.lower() in c["message"].lower():
                hits.append(c)
        return hits

    def cherry_pick(self, repo: str, sha: str, branch: str) -> dict[str, Any]:
        commit = next(c for c in self.repos[repo]["commits"] if c["sha"] == sha)
        if commit.get("conflict"):
            return {"status": "conflict", "files": commit.get("files") or ["unknown"]}
        self.repos[repo]["picks"].append({"sha": sha, "branch": branch})
        return {"status": "applied", "sha": sha}


class MockVM:
    def __init__(self) -> None:
        self.scripts_accept_args = {"gold_single.sh": True, "release_branch.sh": True, "azure-release.sh": True}
        self.script_bodies: dict[str, str] = {
            "gold_single.sh": open_gold_single(),
            "azure-release.sh": "RELEASE_TAG=${1:?usage: azure-release.sh release-X.YY.ZZ}\necho tagging $RELEASE_TAG\n",
            "release_branch.sh": "RELEASE_BRANCH=${1:?usage: release_branch.sh release/X.YY.ZZ}\necho branching $RELEASE_BRANCH\n",
        }
        self.fingerprint = "SHA256:demo-host-key"
        self.files: dict[str, str] = {}
        self.host = "sprouts-test-db"
        self.containers: list[dict[str, Any]] = []

    def check(self) -> dict[str, str]:
        return {"hostname": self.host, "uname": "Linux demo 6.1", "uptime": "up 10 days"}

    def status(self, unit: str, machine: str = "") -> dict[str, str]:
        # Fixture hosts do not run the unit. Say so instead of inventing a process state.
        where = machine or self.host
        return {"unit": unit, "command": "fixture", "output": f"fixture host {where}; {unit} was not measured"}

    def replay(self, command: str, machine: str = "") -> dict[str, str]:
        return {"exit_code": "0", "output": f"fixture did not open SSH. command length {len(command)}"}

    def inspect_service(self, machine: str, hints: list[str]) -> dict[str, Any]:
        from app.mcp.container import plan_from_rows

        rows = []
        details: dict[str, dict[str, Any]] = {}
        for container in self.containers:
            name = str(container.get("name") or "")
            rows.append(
                {
                    "name": name,
                    "image": str(container.get("image") or ""),
                    "status": str(container.get("status") or "Up"),
                    "ports": ",".join(container.get("ports") or []),
                }
            )
            details[name] = {
                "image": container.get("image") or "",
                "ports": list(container.get("ports") or []),
                "mounts": list(container.get("mounts") or []),
                "network": container.get("network") or "",
                "restart": container.get("restart") or "",
                "env_keys": list(container.get("env_keys") or []),
            }
        from app.mcp.container import pick_source

        source = pick_source(rows, hints)
        detail = details.get(source["name"]) if source else None
        return plan_from_rows(machine, rows, hints, detail)

    def clone(self, source: str, dest: str, machine: str) -> dict[str, str]:
        self.containers.append({"name": dest, "image": "cloned", "status": "Up"})
        return {"exit_code": "0", "output": f"fixture recorded {dest} on {machine} from {source}"}

    def run_script(self, script: str, args: list[str]) -> dict[str, Any]:
        body = self.script_bodies[script]
        accepts = "${1:" in body or "$1" in body
        if not accepts:
            return {"ok": False, "reason": "script_no_args", "script": script, "body": body}
        return {"ok": True, "script": script, "args": args, "exit_code": 0, "output": "ok"}

    def update_script(self, script: str, new_body: str) -> None:
        self.script_bodies[script] = new_body

    def read(self, argv: list[str]) -> str:
        return "demo-output"


def open_gold_single() -> str:
    return (
        "#!/bin/bash\n"
        "# usage: gold_single.sh <acr-repo> <digest>\n"
        "set -euo pipefail\n"
        "REPO=$1; DIGEST=$2; ACR=sproutsai1.azurecr.io\n"
        "az acr login --name sproutsai1\n"
        "docker pull $ACR/$REPO@$DIGEST\n"
        "docker tag  $ACR/$REPO@$DIGEST $ACR/$REPO:GOLD\n"
        "docker push $ACR/$REPO:GOLD\n"
    )


class MockAzureCost:
    def query(self, month: str) -> dict[str, Any]:
        return {
            "month": month,
            "currency": "USD",
            "cost_type": "actual",
            "total": 18420.55,
            "previous_total": 17110.20,
            "by_service": [
                {"name": "Virtual Machines", "cost": 7200.0},
                {"name": "Azure Kubernetes Service", "cost": 4100.0},
                {"name": "Container Registry", "cost": 980.0},
                {"name": "Bandwidth", "cost": 640.0},
                {"name": "Storage", "cost": 550.0},
            ],
            "idle": [
                {"type": "unattached_disk", "name": "diag-disk-12", "monthly": 18.4},
                {"type": "unused_public_ip", "name": "old-nat-ip", "monthly": 3.6},
            ],
        }


class MockObservability:
    def query(self, service: str, window: str = "15m") -> dict[str, Any]:
        return {
            "service": service,
            "window": window,
            "error_rate": 0.002,
            "latency_p95_ms": 180,
            "restarts": 0,
            "cpu": 0.21,
            "memory": 0.44,
        }

    def logs(self, app: str, container: str, since: str) -> dict[str, Any]:
        return {
            "app": app,
            "container": container,
            "since": since,
            "patterns": [
                {"pattern": "timeout talking to match-consumer", "count": 14, "first_seen": "today 15:04"},
                {"pattern": "GET /health 200", "count": 2200, "first_seen": "today 00:00"},
            ],
            "samples": ["2026-12-13T15:04:01Z ERROR timeout talking to match-consumer"],
        }


class MockWorld:
    """Bundle of mocks used by the runtime until live connectors are added."""

    def __init__(self) -> None:
        self.jenkins = MockJenkins()
        self.acr = MockACR()
        self.github = MockGitHub()
        self.vm = MockVM()
        self.cost = MockAzureCost()
        self.obs = MockObservability()
        self.shadow = True
        self._seed()

    def _seed(self) -> None:
        latest = _digest("assessment-latest")
        gold = _digest("assessment-gold-old")
        self.acr.seed(
            "assesment-service",
            {"latest": latest, "GOLD": gold, "0.01.28.01": _digest("a1"), "0.01.28.02": _digest("a2")},
        )
        self.acr.seed(
            "sptsbackend",
            {
                "latest": _digest("be-latest"),
                "GOLD": _digest("be-gold"),
                "0.01.28.01": _digest("p1"),
                "0.01.28.02": _digest("p2"),
                "release-0.01.28": _digest("be-gold"),
            },
        )
        self.acr.seed(
            "resume_match",
            {"GOLD": _digest("rm-gold"), "0.01.28.01": _digest("rm1"), "0.01.28.02": _digest("rm2")},
        )
        for job, tag in [
            ("NLP-prod/Assessment-Service-Prod-Deploy", "GOLD"),
            ("NLP-prod/ResumeMatch-Prod-Deploy", "0.01.28.02"),
            ("NLP-prod/ResumeMatch-Prod-Deepseek-Deploy", "0.01.28.02"),
            ("production/SproutsBackend-Prod-Deploy", "GOLD"),
            ("production/Sprouts-GTM-Backend-Prod-Deploy", "GOLD"),
            ("software-stack-pipelines/SproutsBackend-Build", ""),
            ("software-stack-pipelines/SproutsBackend-Deploy", ""),
            ("software-stack-pipelines/SproutsBackend-Dev-Deploy", ""),
            ("software-stack-pipelines/Enrichment-Dev-Deploy", ""),
            ("software-stack-pipelines/Enrichment-New-Dev-Deploy", ""),
            ("candidate-platform/FraudDetectionCV-CP-Staging-Build", ""),
            ("candidate-platform/FraudDetectionCV-CP-Staging-Deploy", ""),
            ("Patch Release/PatchRelease-Assessment-Service-Build", ""),
            ("Patch Release/PatchRelease-SproutsBackend-Build", ""),
            ("Patch Release/Patch Release-Resume-Match-Build", ""),
            ("Release/Prod-Deployments-Trigger", "GOLD"),
        ]:
            self.jenkins.seed_job(job, tag or "GOLD")
        self.github.seed_repo(
            "sproutsai-engg/assessment-service",
            ["dev", "main", "release/0.01.28"],
            [
                {"sha": "a1b2c3d", "message": "fix login redirect", "conflict": False},
                {"sha": "deadbeef", "message": "bad merge", "conflict": True, "files": ["app.py"]},
            ],
        )
        self.github.seed_repo(
            "Sproutsai-dev/sproutsai-backend",
            ["dev", "main", "release/0.01.28"],
            [{"sha": "a1b2c3d", "message": "fix login redirect", "conflict": False}],
        )
