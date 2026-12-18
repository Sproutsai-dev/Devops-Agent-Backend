"""Which PEM opens which VM.

Each file in creds/ has a product, an environment, and a role. A question is
scored against those tags. The winning machine is the one SSH uses.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Callable

_FILE = Path(__file__).resolve().parents[2] / "config" / "machines.json"


def load_machines() -> list[dict[str, Any]]:
    """The five tagged machines. An empty file yields an empty list."""
    if not _FILE.is_file():
        return []
    data = json.loads(_FILE.read_text())
    return [dict(item) for item in data.get("machines") or []]


def get_machine(machine_id: str) -> dict[str, Any]:
    """One catalogue entry by id. Unknown ids fall back to the test database VM."""
    machines = load_machines()
    for machine in machines:
        if machine.get("id") == machine_id:
            return dict(machine)
    for machine in machines:
        if machine.get("id") == "sprouts-test-db":
            return dict(machine)
    return {"id": "sprouts-test-db", "pem": "sprouts-test-db_key.pem", "tags": ["test", "db"], "host_hints": []}


def select_machine(prompt: str) -> dict[str, Any]:
    """Pick the VM whose tags match the question. App is the default for a consumer."""
    text = (prompt or "").lower()
    # A named machine id in the question wins before the tag score.
    for machine in load_machines():
        if machine["id"] in text:
            chosen = dict(machine)
            chosen["reason"] = f"named {machine['id']}"
            return chosen

    product = "metantz" if "metantz" in text else "sprouts"
    if any(word in text for word in ("prod", "production")):
        env = "prod"
    elif any(word in text for word in ("test", "staging")):
        env = "test"
    else:
        configured = (os.environ.get("OPS_ENV") or "staging").lower()
        env = "prod" if configured.startswith("prod") else "test"
    # Database words select the db PEM. A consumer or a plain "vm" selects the app PEM.
    if any(word in text for word in ("database", "mongo", "postgres", "redis")) or _has_word(text, "db"):
        role = "db"
    else:
        role = "app"

    best: dict[str, Any] | None = None
    best_score = -1
    for machine in load_machines():
        score = 0
        if machine.get("product") == product:
            score += 5
        if machine.get("env") == env:
            score += 4
        if machine.get("role") == role:
            score += 4
        # A question never lands on the other environment's machine: with no test VM for a product,
        # a test question stays on a test VM rather than reaching production.
        if machine.get("env") != env:
            score -= 20
        if score > best_score:
            best = machine
            best_score = score
    chosen = dict(best or get_machine(""))
    chosen["reason"] = f"product={product} env={env} role={role}"
    return chosen


def choose_job(jobs: list[str], prompt: str) -> str:
    """The Jenkins job whose name shares the most words with the question."""
    words = set(_words(prompt))
    best = ""
    best_score = -1
    for job in jobs:
        if not job:
            continue
        tokens = set(_words(job))
        score = len(tokens & words)
        shorter = not best or len(job) < len(best)
        if score > best_score or (score == best_score and shorter):
            best = job
            best_score = score
    return best


def jobs_for_prompt(service: Any, prompt: str) -> list[str]:
    """Prod questions use prod deploy jobs. Test questions use the staging or patch job."""
    if service is None:
        return []
    text = (prompt or "").lower()
    prod = list(getattr(service, "prod_deploy_jobs", None) or [])
    staging = [getattr(service, "staging_deploy_job", "") or "", getattr(service, "patch_build_job", "") or ""]
    staging = [job for job in staging if job]
    if any(word in text for word in ("prod", "production")) and prod:
        return prod
    if any(word in text for word in ("test", "staging")) and staging:
        return staging
    if prod:
        return prod
    return staging


def host_env_key(machine_id: str) -> str:
    return "VM_HOST_" + machine_id.upper().replace("-", "_")


def resolve_host(machine: dict[str, Any], lookup: Callable[[str], str] | None = None) -> str:
    """Address for SSH. An explicit host wins, then the legacy test host, then Tailscale."""
    read = lookup or (lambda name: os.environ.get(name) or "")
    explicit = (read(host_env_key(str(machine.get("id") or ""))) or "").strip()
    if explicit:
        return explicit
    if machine.get("id") == "sprouts-test-db":
        legacy = (read("VM_TEST_HOST") or "").strip()
        if legacy:
            return legacy
    return tailscale_host(list(machine.get("host_hints") or []))


def tailscale_host(hints: list[str]) -> str:
    """Tailscale DNS name whose hostname contains one of the hints. Empty when Tailscale is absent."""
    if not hints:
        return ""
    try:
        completed = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if completed.returncode != 0 or not completed.stdout.strip():
        return ""
    try:
        data = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return ""
    peers: list[dict[str, Any]] = []
    if isinstance(data.get("Self"), dict):
        peers.append(data["Self"])
    peers.extend(peer for peer in (data.get("Peer") or {}).values() if isinstance(peer, dict))
    # Longer hints are tried first so sprouts-prod-app-vm is not claimed by a shorter name.
    ordered = sorted((hint.lower() for hint in hints if hint), key=len, reverse=True)
    for hint in ordered:
        for peer in peers:
            blob = f"{peer.get('HostName') or ''} {peer.get('DNSName') or ''}".lower()
            if hint in blob:
                # The .ts.net name needs MagicDNS. The Tailscale IP does not.
                for address in peer.get("TailscaleIPs") or []:
                    text = str(address)
                    if text.count(".") == 3 or ":" in text:
                        return text
                dns = str(peer.get("DNSName") or "").rstrip(".")
                return dns or str(peer.get("HostName") or "")
    return ""


def tagged_inventory(pem_names: list[str]) -> list[dict[str, Any]]:
    """Tags for the API. PEM text and host addresses are not included."""
    present = set(pem_names)
    listed = []
    for machine in load_machines():
        listed.append(
            {
                "id": machine.get("id"),
                "pem": machine.get("pem"),
                "product": machine.get("product"),
                "env": machine.get("env"),
                "role": machine.get("role"),
                "tags": list(machine.get("tags") or []),
                "pem_present": machine.get("pem") in present,
            }
        )
    return listed


def _words(text: str) -> list[str]:
    cleaned = []
    token = []
    for char in text.lower():
        if char.isalnum():
            token.append(char)
        elif token:
            cleaned.append("".join(token))
            token = []
    if token:
        cleaned.append("".join(token))
    return cleaned


def _has_word(text: str, word: str) -> bool:
    return f" {word} " in f" {text} "
