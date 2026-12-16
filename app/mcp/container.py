"""A second container copied from the one already running.

The image, env, mounts, network, and restart policy are read with docker
inspect on the VM at the moment the write runs. This process stores the
source name and the new name. Env values are never copied into the plan.
Host ports are not copied, because the running container already binds them.
"""

from __future__ import annotations

import re
from typing import Any

_NAME = re.compile(r"^[A-Za-z0-9._-]{1,80}$")

# Runs on the VM. docker inspect is the source of truth, so a stale plan cannot invent an image.
CLONE_SCRIPT = r"""
import json, subprocess, sys

def clone(src, dst):
    if not src or not dst or src == dst:
        sys.stderr.write("source and destination must differ\n")
        return 2
    listed = subprocess.check_output(["docker", "ps", "-a", "--format", "{{.Names}}"], text=True)
    names = [line.strip() for line in listed.splitlines() if line.strip()]
    if dst in names:
        sys.stderr.write("refusing to replace existing container %s\n" % dst)
        return 2
    raw = subprocess.check_output(["docker", "inspect", src])
    inspected = json.loads(raw)[0]
    config = inspected.get("Config") or {}
    host = inspected.get("HostConfig") or {}
    image = config.get("Image") or ""
    if not image:
        sys.stderr.write("inspected container has no image\n")
        return 2
    argv = ["docker", "run", "-d", "--name", dst]
    restart = ((host.get("RestartPolicy") or {}).get("Name") or "")
    if restart and restart != "no":
        argv.extend(["--restart", restart])
    # Published host ports belong to the container that is already running.
    for item in config.get("Env") or []:
        if isinstance(item, str) and "=" in item:
            argv.extend(["-e", item])
    for bind in host.get("Binds") or []:
        argv.extend(["-v", bind])
    network = host.get("NetworkMode") or ""
    if network and network not in {"default", "bridge"}:
        argv.extend(["--network", network])
    entry = config.get("Entrypoint") or []
    if entry:
        argv.extend(["--entrypoint", entry[0]])
    argv.append(image)
    command = list(config.get("Cmd") or [])
    if entry and len(entry) > 1:
        command = entry[1:] + command
    argv.extend(command)
    completed = subprocess.run(argv, capture_output=True, text=True)
    sys.stdout.write(completed.stdout or "")
    # Stderr from docker can echo an env assignment. Keep it off the report.
    if completed.returncode != 0:
        sys.stderr.write("docker run failed\n")
    return completed.returncode
"""


def safe_name(value: str) -> str:
    text = (value or "").strip()
    return text if _NAME.fullmatch(text) else ""


def parse_ps(text: str) -> list[dict[str, str]]:
    """Lines from docker ps: name, image, status, ports."""
    rows = []
    for line in (text or "").splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or not safe_name(parts[0]):
            continue
        rows.append(
            {
                "name": parts[0].strip(),
                "image": parts[1].strip() if len(parts) > 1 else "",
                "status": parts[2].strip() if len(parts) > 2 else "",
                "ports": parts[3].strip() if len(parts) > 3 else "",
            }
        )
    return rows


def pick_source(rows: list[dict[str, str]], hints: list[str]) -> dict[str, str] | None:
    """The running container whose name matches the service. Exact names rank first."""
    cleaned = [hint.lower() for hint in hints if hint]
    best: dict[str, str] | None = None
    best_score = 0
    for row in rows:
        name = row["name"].lower()
        score = 0
        for hint in cleaned:
            if name == hint:
                score += 10
            elif hint in name or name in hint:
                score += 5
        if score and "up" in row.get("status", "").lower():
            score += 2
        if score > best_score:
            best = row
            best_score = score
    return best


def next_name(existing: list[str], source: str) -> str:
    """match-consumer becomes match-consumer-2, then -3, until the name is free."""
    taken = set(existing)
    number = 2
    while f"{source}-{number}" in taken:
        number += 1
    return f"{source}-{number}"


def public_detail(inspected: dict[str, Any]) -> dict[str, Any]:
    """Fields safe to store. Env values from Config.Env are dropped."""
    config = inspected.get("Config") or {}
    host = inspected.get("HostConfig") or {}
    keys = []
    for item in config.get("Env") or []:
        if isinstance(item, str) and "=" in item:
            keys.append(item.split("=", 1)[0])
    return {
        "image": config.get("Image") or "",
        "ports": list((host.get("PortBindings") or {}).keys()),
        "mounts": [str(bind) for bind in (host.get("Binds") or [])],
        "network": host.get("NetworkMode") or "",
        "restart": ((host.get("RestartPolicy") or {}).get("Name") or ""),
        "env_keys": keys,
    }


def plan_from_rows(
    machine_id: str,
    rows: list[dict[str, str]],
    hints: list[str],
    detail: dict[str, Any] | None = None,
    reach: str = "",
) -> dict[str, Any]:
    """Choose the source container and the new name. No write happens here."""
    source = pick_source(rows, hints)
    if not source:
        hint_text = ", ".join(hints) or "the service"
        return {
            "ok": True,
            "machine": machine_id,
            "source": "",
            "dest": "",
            "summary": f"{machine_id}: no running container matched {hint_text}. {reach}".strip(),
        }
    dest = next_name([row["name"] for row in rows], source["name"])
    info = detail or {}
    image = info.get("image") or source.get("image") or ""
    ports = info.get("ports") or []
    summary = (
        f"{machine_id}: container {source['name']} image {image or 'unknown'}. "
        f"Prepared {dest}. Host ports ({len(ports)}) are not copied. "
        f"{len(info.get('env_keys') or [])} env keys stay on the VM."
    )
    return {
        "ok": True,
        "machine": machine_id,
        "source": source["name"],
        "dest": dest,
        "image": image,
        "ports": ports,
        "mounts": info.get("mounts") or [],
        "network": info.get("network") or "",
        "restart": info.get("restart") or "",
        "env_count": len(info.get("env_keys") or []),
        "summary": summary,
    }
