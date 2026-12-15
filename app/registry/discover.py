"""Automatic registry discovery (D39, section 17.4) and patch tag arithmetic (18.4)."""

from __future__ import annotations

import re
from typing import Any

IMAGE_RE = re.compile(r"IMAGE_NAME\s*=\s*[\"']?([A-Za-z0-9._/-]+)")
ACR_RE = re.compile(r"ACR_LOGIN_SERVER\s*=\s*[\"']?([A-Za-z0-9._-]+)")
CONTAINER_RE = re.compile(r"CONTAINER_(?:MAIN|CONSUMER)\s*=\s*[\"']?([A-Za-z0-9._-]+)")
GIT_RE = re.compile(r"(?:GIT_URL|REPO_URL|git@|https://github.com/)([^\s\"']+)")
TAG_RE = re.compile(r"^TAG=", re.M)


def next_patch_tag(tags: list[str], release: str) -> str:
    """Highest X.YY.ZZ.NN plus one, or .01 if none exist (section 18.4, D13)."""
    pat = re.compile(rf"^{re.escape(release)}\.(\d{{2}})$")
    nums = [int(m.group(1)) for t in tags if (m := pat.match(t))]
    return f"{release}.{(max(nums) + 1) if nums else 1:02d}"


def extract_from_script(script: str) -> dict[str, Any]:
    """Pull ACR repo, containers and git URL from a Jenkins job script (T0)."""
    image = IMAGE_RE.search(script)
    acr = ACR_RE.search(script)
    containers = CONTAINER_RE.findall(script)
    git = GIT_RE.search(script)
    return {
        "acr_repo": (image.group(1) if image else "").split("/")[-1],
        "acr_login": acr.group(1) if acr else "",
        "containers": containers,
        "github_hint": git.group(0) if git else "",
        "has_tag_line": bool(TAG_RE.search(script)),
    }


def discover_registry(jobs: list[dict[str, Any]]) -> dict[str, Any]:
    """Group jobs that share an image or repo into a draft registry.

    Conflicts and gaps are flagged for admin review. GTM jobs get full_release: false (D11).
    """
    grouped: dict[str, dict[str, Any]] = {}
    flags: list[str] = []
    for job in jobs:
        name = job.get("name") or ""
        view = job.get("view") or ""
        script = job.get("script") or ""
        extracted = extract_from_script(script)
        key = extracted["acr_repo"] or name.lower()
        bucket = grouped.setdefault(
            key,
            {
                "acr_repo": extracted["acr_repo"],
                "containers": set(),
                "jobs": [],
                "github_hint": extracted["github_hint"],
                "confidence": "high" if extracted["acr_repo"] else "low",
            },
        )
        bucket["jobs"].append(f"{view}/{name}" if view else name)
        bucket["containers"].update(extracted["containers"])
        if "GTM" in name.upper():
            bucket["full_release"] = False
        if not extracted["acr_repo"]:
            flags.append(f"no image name in {name}")

    services = {}
    for key, bucket in grouped.items():
        services[key] = {
            "acr_repo": bucket["acr_repo"],
            "containers": sorted(bucket["containers"]),
            "jobs": bucket["jobs"],
            "github_hint": bucket["github_hint"],
            "full_release": bucket.get("full_release", True),
            "confidence": bucket["confidence"],
        }
    return {"services": services, "flags": flags, "needs_review": bool(flags)}
