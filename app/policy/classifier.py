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

_VM_T0_CMDS |= {"stat", "wc", "lsof", "pgrep", "pidof", "vmstat", "iostat", "mpstat", "last", "lastlog", "w", "who", "getent", "groups", "which", "file", "readlink", "sha256sum", "md5sum", "findmnt", "env", "printenv", "host", "ping"}
_VM_T0_COMPOUND |= {
    ("docker", "version"), ("docker", "info"), ("docker", "port"), ("docker", "top"), ("docker", "diff"), ("docker", "history"),
    ("docker", "system", "df"), ("docker", "network", "ls"), ("docker", "network", "inspect"), ("docker", "volume", "ls"), ("docker", "volume", "inspect"),
    ("docker", "image", "ls"), ("docker", "image", "inspect"), ("docker", "container", "ls"), ("docker", "container", "inspect"),
    ("docker", "compose", "ls"), ("docker", "compose", "logs"), ("docker", "compose", "images"),
    ("systemctl", "show"), ("systemctl", "cat"), ("systemctl", "is-failed"), ("systemctl", "list-unit-files"), ("systemctl", "--failed"),
    ("nginx", "-v"), ("nginx", "-V"), ("ufw", "status"), ("tailscale", "status"), ("tailscale", "ip"),
}
# Reading the environment prints secrets.
_VM_T0_CMDS -= {"env", "printenv"}
_IP_CHANGES = {"add", "del", "delete", "set", "flush", "change", "replace", "append", "up", "down"}
_FIND_CHANGES = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls", "-fprint0"}
# Commands that keep running until someone stops them. Nobody is at that terminal, so the step would never finish.
_ENDLESS = {"watch", "vi", "vim", "nano", "emacs", "less", "more", "htop", "iotop", "nethogs", "tcpdump", "screen", "tmux"}
_WIPES = {"wipefs", "fdisk", "sfdisk", "sgdisk", "parted", "shred", "blkdiscard"}
# Without these the agent and its admins lose the server.
_ACCESS_UNITS = {"ssh", "sshd", "tailscaled", "networking", "networkmanager", "systemd-networkd", "systemd-resolved", "walinuxagent"}
_ROOTS = {"/", "/etc", "/usr", "/var", "/home", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/root", "/srv", "/mnt", "/data", "/dev", "/proc", "/sys", "/run", "/var/lib", "/var/lib/docker", "~", "$home", "/usr/local", "/usr/bin", "/usr/lib"}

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


def _short(args: Sequence[str], letter: str) -> bool:
    return any(re.fullmatch(rf"-[A-Za-z0-9]*{letter}[A-Za-z0-9]*", a) for a in args)


def _is_root(path: str) -> bool:
    bare = path.lower().rstrip("*").rstrip("/") or "/"
    return path.startswith(("/", "~", "$")) and bare in _ROOTS


def _never_ends(cmd: list[str]) -> bool:
    head, args = cmd[0], cmd[1:]
    if head in _ENDLESS:
        return not (head == "tcpdump" and "-c" in args)
    if head == "top":
        return not _short(args, "b")
    if head == "ping":
        return "-c" not in args
    if head == "tail":
        return _short(args, "[fF]") or any(a.startswith(("--follow", "--retry")) for a in args)
    if head == "journalctl":
        return "--follow" in args or _short([a for a in args], "f")
    if head in {"vmstat", "iostat", "mpstat"}:
        numbers = [a for a in args if a.isdigit()]
        return len(numbers) == 1
    if head == "docker":
        rest = args[1:] if args[:1] == ["compose"] else args
        if "logs" in rest[:1]:
            return "--follow" in rest or _short(rest, "f")
        if rest[:1] == ["events"]:
            return "--until" not in " ".join(rest)
        if rest[:1] == ["stats"]:
            return "--no-stream" not in rest
        if rest[:1] == ["exec"]:
            return any(a in {"-it", "-ti", "-i", "-t"} for a in rest)
    return False


def _reads_local_url(args: list[str]) -> bool:
    """curl that only GETs an address of the server itself. Any other flag, method or host is a change."""
    urls = [a for a in args if not a.startswith("-") and not a.isdigit()]
    flags = [a for a in args if a.startswith("-")]
    plain = all(re.fullmatch(r"-[sSfIivkL]+|-m|--max-time|--silent|--show-error|--fail|--head|--include|--connect-timeout", f) for f in flags)
    return len(urls) == 1 and plain and bool(re.match(r"(?i)^(?:https?://)?(?:localhost|127\.0\.0\.1)(?::\d+)?(?:/|$)", urls[0]))


def _blocked(cmd: list[str]) -> str:
    """Why a command never runs here, whoever approves it, or ""."""
    head, args = cmd[0], cmd[1:]
    words = [a for a in args if not a.startswith("-")]
    if head in _WIPES and not (head in {"fdisk", "sfdisk", "parted"} and ("-l" in args or "--list" in args)) or head.startswith("mkfs"):
        return "it erases a disk"
    if head == "dd" and any(a.startswith("of=/dev/") for a in args):
        return "it overwrites a disk"
    if head in {"rm", "chmod", "chown", "chgrp"} and (_short(args, "[rR]") or "--recursive" in args) and any(_is_root(w) for w in words):
        return f"{head} on a whole system folder"
    if head == "find" and "-delete" in args and words and _is_root(words[0]) and not any(a in args for a in ("-name", "-iname", "-path", "-regex", "-mtime")):
        return "it deletes a whole system folder"
    if head == "systemctl" and args[:1] and args[0] in {"stop", "disable", "mask", "kill"} and any(w.lower().removesuffix(".service") in _ACCESS_UNITS for w in args[1:]):
        return "it cuts the connection to the server"
    if head == "service" and len(words) == 2 and words[0].lower() in _ACCESS_UNITS and words[1] == "stop":
        return "it cuts the connection to the server"
    if (head == "tailscale" and words[:1] and words[0] in {"down", "logout"}) or (head == "iptables" and {"-F", "--flush"} & set(args)):
        return "it cuts the connection to the server"
    if head == "ip" and "link" in args and "down" in args:
        return "it cuts the connection to the server"
    if head in {"poweroff", "halt"} or (head == "shutdown" and not {"-r", "-c"} & set(args)) or (head == "init" and args[:1] == ["0"]):
        return "it turns the server off, and nobody can turn it on from here"
    return ""


def _classify_vm(tokens: tuple[str, ...]) -> Classification:
    cmd = list(tokens)
    sudo = False
    if cmd and cmd[0] == "sudo":
        sudo = True
        cmd = cmd[1:]
    if not cmd:
        return Classification(RiskTier.T3, "empty after sudo", tokens, "vm")

    why = _blocked(cmd)
    if why:
        return Classification(RiskTier.T3, why, tokens, "vm")
    if _never_ends(cmd):
        return Classification(RiskTier.T3, "it never ends on its own; read a fixed number of lines or one sample instead", tokens, "vm")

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

    words = [a for a in cmd[1:] if not a.startswith("-")]
    if cmd[0] in {"reboot", "shutdown", "truncate", "userdel", "groupdel"} or (cmd[0] in {"apt", "apt-get", "yum", "dnf"} and words[:1] and words[0] in {"remove", "purge", "autoremove", "erase"}):
        return Classification(RiskTier.T2, "it cannot be undone", tokens, "vm")
    if cmd[0] == "journalctl" and any(a.startswith(("--vacuum", "--rotate", "--flush")) for a in cmd[1:]):
        return Classification(RiskTier.T2, "journalctl deleting old logs", tokens, "vm")
    if cmd[:3] == ["docker", "compose", "down"] and ({"-v", "--volumes"} & set(cmd)):
        return Classification(RiskTier.T2, "it deletes the volumes", tokens, "vm")
    if cmd[:2] == ["docker", "builder"] and "prune" in cmd:
        return Classification(RiskTier.T2, "vm delete-family command", tokens, "vm")
    if (cmd[0] == "hostname" and words) or (cmd[0] == "date" and (any(a.startswith(("-s", "--set")) for a in cmd[1:]) or any(w.isdigit() for w in words))):
        return Classification(_raise_sudo(RiskTier.T1, sudo), f"{cmd[0]} changing a setting", tokens, "vm")
    if cmd[0] in {"ip", "route", "ifconfig", "mount", "sysctl", "timedatectl", "hostnamectl"}:
        change = (set(cmd[1:]) & _IP_CHANGES) if cmd[0] == "ip" else [w for w in words if not (cmd[0] == "sysctl" and "=" not in w and "-w" not in cmd and "-p" not in cmd) and w not in {"status", "show", "list"}]
        if cmd[0] == "ifconfig" and len(words) <= 1:
            change = []
        if cmd[0] == "sysctl" and {"-w", "-p", "--system", "--load"} & set(cmd):
            change = ["write"]
        return Classification(_raise_sudo(RiskTier.T1, sudo) if change else RiskTier.T0, f"{cmd[0]} change" if change else "vm allow-listed read", tokens, "vm")
    if cmd[0] == "curl" and _reads_local_url(cmd[1:]):
        return Classification(RiskTier.T0, "vm allow-listed read (local health check)", tokens, "vm")
    if cmd[0] in {"fdisk", "sfdisk", "parted"}:
        return Classification(RiskTier.T0, "vm allow-listed read", tokens, "vm")
    if cmd[0] == "find" and not _FIND_CHANGES & set(cmd):
        return Classification(RiskTier.T0, "vm allow-listed read", tokens, "vm")

    # sudo in front of an allow-listed read is still a read (root is often needed to see logs and units).
    if cmd[0] in _VM_T0_CMDS:
        return Classification(RiskTier.T0, "vm allow-listed read", tokens, "vm")

    for compound in _VM_T0_COMPOUND:
        if tuple(cmd[: len(compound)]) == compound:
            return Classification(RiskTier.T0, "vm allow-listed read", tokens, "vm")

    if cmd[0] in _VM_T0_PREFIX:
        # cat/head/tail/grep limited to log and config paths
        paths = [a for a in cmd[1:] if not a.startswith(("-", "+")) and not a.isdigit()]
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
