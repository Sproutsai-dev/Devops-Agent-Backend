"""Deterministic risk-tier classifier (section 7). The model never assigns tiers."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from enum import Enum
from typing import Sequence

from app.policy.allowlist import FORBIDDEN_PATH_GLOBS, FORBIDDEN_PATH_MARKERS, job_is_forbidden


class RiskTier(str, Enum):
    T0 = "T0"  # read
    T1 = "T1"  # create / insert / update
    T2 = "T2"  # delete
    T3 = "T3"  # blocked


# Shell metacharacters that hide a second command. Argument lists only.
_SHELL_META = re.compile(r"[|;&`$<>]|\|\||&&|\$\(")

_AZ_T0 = {"show", "list", "get", "query", "exists", "describe", "status"}
_AZ_T1 = {"create", "update", "set", "add", "start", "stop", "restart", "import", "tag"}
_AZ_T2 = {"delete", "purge", "remove", "untag"}

_VM_T0_CMDS = {
    "ls",
    "df",
    "free",
    "uptime",
    "ps",
    "uname",
    "hostname",
    "whoami",
    "id",
    "date",
    "ss",
    "netstat",
    "lsblk",
    "du",
    "nproc",
    "lscpu",
    "dig",
    "nslookup",
}
# GPU reads. These flags change the GPU (reset, power, clocks, modes) and are never reads.
_NVIDIA_CHANGES = {"-r", "--gpu-reset", "-pm", "--persistence-mode", "-pl", "--power-limit", "-ac", "--applications-clocks", "-rac",
                   "-c", "--compute-mode", "-e", "--ecc-config", "-am", "-lgc", "-rgc", "-lmc", "-rmc", "-mig", "--multi-instance-gpu"}
_VM_T0_COMPOUND = {
    ("top", "-b", "-n1"),
    ("docker", "ps"),
    ("docker", "images"),
    ("docker", "inspect"),
    ("docker", "logs"),
    ("systemctl", "status"),
    ("systemctl", "is-active"),
    ("systemctl", "is-enabled"),
    ("systemctl", "list-units"),
    ("systemctl", "list-timers"),
    ("nginx", "-t"),
    ("nginx", "-T"),
    ("crontab", "-l"),
    ("certbot", "certificates"),
    ("docker", "stats", "--no-stream"),
    ("docker", "compose", "ps"),
}
_VM_T0_PREFIX = {"journalctl", "tail", "head", "grep", "cat"}
_VM_T2 = {
    ("rm",),
    ("docker", "rm"),
    ("docker", "rmi"),
    ("docker", "system", "prune"),
    ("docker", "image", "prune"),
    ("docker", "container", "prune"),
    ("docker", "volume", "prune"),
    ("docker", "volume", "rm"),
    ("docker", "network", "prune"),
    ("kubectl", "delete"),
}

_LOG_CONFIG_PATH = re.compile(r"(?i)(/var/log/|/etc/|\.log$|\.conf$|\.yaml$|\.yml$|\.toml$|/proc/)")


@dataclass(frozen=True)
class Classification:
    tier: RiskTier
    reason: str
    argv: tuple[str, ...]
    system: str


def _raise_for_force(tier: RiskTier, argv: Sequence[str]) -> RiskTier:
    """--yes and --force raise the tier by one (capped at T3)."""
    flags = {a.lower() for a in argv}
    if "--yes" in flags or "--force" in flags or "-f" in flags and "az" in argv[:1]:
        order = [RiskTier.T0, RiskTier.T1, RiskTier.T2, RiskTier.T3]
        idx = order.index(tier)
        return order[min(idx + 1, len(order) - 1)]
    return tier


def _forbidden_path(argv: Sequence[str]) -> bool:
    joined = " ".join(argv)
    lowered = joined.lower()
    if any(m in lowered for m in FORBIDDEN_PATH_MARKERS):
        return True
    if any(g in lowered for g in FORBIDDEN_PATH_GLOBS):
        return True
    if re.search(r"(?i)key[^/\\]*\.json", joined):
        return True
    if "/.ssh" in lowered or "~/.ssh" in lowered:
        return True
    return False


def classify(
    argv: Sequence[str] | str,
    *,
    system: str,
    job: str | None = None,
) -> Classification:
    """Assign T0–T3 from argv. Unknown verbs are at least T1."""
    if isinstance(argv, str):
        try:
            tokens = tuple(shlex.split(argv))
        except ValueError:
            return Classification(RiskTier.T3, "unparseable command", (), system)
    else:
        tokens = tuple(str(a) for a in argv)

    if not tokens:
        return Classification(RiskTier.T3, "empty command", tokens, system)

    # Shell expressions are never executed.
    joined = " ".join(tokens)
    if _SHELL_META.search(joined):
        return Classification(RiskTier.T3, "shell metacharacters rejected", tokens, system)

    if _forbidden_path(tokens):
        return Classification(RiskTier.T3, "path touches keys or secrets (D16)", tokens, system)

    # Disk wipe / recursive root delete is blocked even without shell metacharacters (table 16).
    if tokens[:1] == ("rm",) and ("-rf" in tokens or "-fr" in tokens) and "/" in tokens:
        return Classification(RiskTier.T3, "rm -rf / is blocked", tokens, system)

    if job and job_is_forbidden(job):
        return Classification(RiskTier.T3, "job is on the never-touch list (3.2)", tokens, system)

    sys = system.lower()
    if sys in {"azure", "az", "acr"}:
        return _classify_azure(tokens)
    if sys in {"vm", "ssh", "edge"}:
        return _classify_vm(tokens)
    if sys in {"github", "git"}:
        return _classify_github(tokens)
    if sys in {"jenkins"}:
        return _classify_jenkins(tokens, job)
    if sys in {"prometheus", "grafana", "alertmanager", "loki", "obs"}:
        return _classify_obs(tokens)
    return Classification(RiskTier.T1, "unknown system treated as write", tokens, system)


def _classify_azure(tokens: tuple[str, ...]) -> Classification:
    # az <group> [<subgroup> ...] <verb> — pick the first recognised verb in the argv.
    parts = [t.lower() for t in tokens if not t.startswith("-")]
    if parts and parts[0] in {"az", "azure"}:
        parts = parts[1:]
    verb = ""
    for token in parts:
        base = token.split("-")[0]
        if token in _AZ_T0 or token in _AZ_T1 or token in _AZ_T2 or base in _AZ_T0:
            verb = base if base in _AZ_T0 and token not in _AZ_T1 | _AZ_T2 else token
            if token.startswith("show") or token.startswith("list") or token.startswith("get"):
                verb = "show"
            break
    if not verb and parts:
        verb = parts[-1]
    if verb in _AZ_T0:
        tier = RiskTier.T0
    elif verb in _AZ_T2:
        tier = RiskTier.T2
    elif verb in _AZ_T1 or not verb:
        tier = RiskTier.T1
    else:
        tier = RiskTier.T1  # unknown verb is at least T1
    tier = _raise_for_force(tier, tokens)
    return Classification(tier, f"azure verb={verb or 'unknown'}", tokens, "azure")


def _classify_vm(tokens: tuple[str, ...]) -> Classification:
    cmd = list(tokens)
    sudo = False
    if cmd and cmd[0] == "sudo":
        sudo = True
        cmd = cmd[1:]
    if not cmd:
        return Classification(RiskTier.T3, "empty after sudo", tokens, "vm")

    # T2 delete family
    for prefix in _VM_T2:
        if tuple(cmd[: len(prefix)]) == prefix:
            tier = RiskTier.T2
            if sudo:
                tier = RiskTier.T3 if False else RiskTier.T2  # sudo flagged; still T2 min
            return Classification(
                _raise_sudo(tier, sudo),
                "vm delete-family command",
                tokens,
                "vm",
            )

    if cmd[0] == "nvidia-smi":
        if any(a.split("=")[0] in _NVIDIA_CHANGES for a in cmd[1:]):
            return Classification(_raise_sudo(RiskTier.T1, sudo), "nvidia-smi setting change", tokens, "vm")
        return Classification(RiskTier.T0, "vm allow-listed read (GPU)", tokens, "vm")

    # sudo in front of an allow-listed read is still a read (root is often needed to see logs and units).
    if cmd[0] in _VM_T0_CMDS:
        return Classification(RiskTier.T0, "vm allow-listed read", tokens, "vm")

    for compound in _VM_T0_COMPOUND:
        if tuple(cmd[: len(compound)]) == compound:
            return Classification(RiskTier.T0, "vm allow-listed read", tokens, "vm")

    if cmd[0] in _VM_T0_PREFIX:
        # cat/head/tail/grep limited to log and config paths
        paths = [a for a in cmd[1:] if not a.startswith("-")]
        if cmd[0] in {"cat", "head", "tail"} and paths:
            if not all(_LOG_CONFIG_PATH.search(p) for p in paths):
                return Classification(
                    _raise_sudo(RiskTier.T1, sudo),
                    "read outside log/config paths",
                    tokens,
                    "vm",
                )
        return Classification(RiskTier.T0, "vm allow-listed read", tokens, "vm")

    if cmd[0] in {"bash", "sh"} and any(s.endswith((".sh",)) for s in cmd):
        return Classification(_raise_sudo(RiskTier.T1, sudo), "fixed script", tokens, "vm")

    return Classification(_raise_sudo(RiskTier.T1, sudo), "vm command not on T0 allow-list", tokens, "vm")


def _raise_sudo(tier: RiskTier, sudo: bool) -> RiskTier:
    if not sudo:
        return tier
    order = [RiskTier.T0, RiskTier.T1, RiskTier.T2, RiskTier.T3]
    return order[min(order.index(tier) + 1, 3)]


def _classify_github(tokens: tuple[str, ...]) -> Classification:
    action = tokens[0].lower()
    joined = " ".join(tokens).lower()
    if action in {"find", "list", "get", "diff", "log", "show", "status", "latest", "exists"}:
        return Classification(RiskTier.T0, "github read", tokens, "github")
    if "force" in joined or "--force" in joined or "-f" in tokens:
        return Classification(RiskTier.T3, "force push is blocked", tokens, "github")
    if action in {"delete"} or "delete_branch" in action:
        return Classification(RiskTier.T2, "github delete", tokens, "github")
    if action in {"revert"}:
        return Classification(RiskTier.T2, "github revert", tokens, "github")
    if action in {"push", "cherry-pick", "cherry_pick", "pr", "open_pr", "merge", "branch"}:
        return Classification(RiskTier.T1, "github write to release/*", tokens, "github")
    return Classification(RiskTier.T1, "github write", tokens, "github")


def _classify_jenkins(tokens: tuple[str, ...], job: str | None) -> Classification:
    action = tokens[0].lower() if tokens else ""
    if action in {"list", "get", "get_config", "get_build", "get_console", "status"}:
        return Classification(RiskTier.T0, "jenkins read", tokens, "jenkins")
    if action in {"delete", "delete_job"}:
        return Classification(RiskTier.T3, "jenkins job deletion is blocked", tokens, "jenkins")
    if action in {"build", "set_tag", "create_job", "create", "update"}:
        return Classification(RiskTier.T1, "jenkins write", tokens, "jenkins")
    return Classification(RiskTier.T1, "jenkins unknown action", tokens, "jenkins")


def _classify_obs(tokens: tuple[str, ...]) -> Classification:
    action = tokens[0].lower() if tokens else "query"
    if action in {"create_silence", "silence", "annotate"}:
        return Classification(RiskTier.T1, "alertmanager write", tokens, "obs")
    return Classification(RiskTier.T0, "observability read", tokens, "obs")
