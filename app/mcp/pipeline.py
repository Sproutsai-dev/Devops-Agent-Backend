"""Commands observed in a Jenkins job. The agent replays these, it does not invent them."""

from __future__ import annotations

import re
from html import unescape

# A pipeline script that wipes a disk, opens a remote shell, or reads a key is not replayed.
_BLOCKED = re.compile(
    r"rm\s+-rf\s+/|mkfs|shutdown|reboot|poweroff|"
    r"curl[^|\n]*\|\s*(sh|bash)|wget[^|\n]*\|\s*(sh|bash)|"
    r"dd\s+if=|>\s*/dev/|chmod\s+777|\.pem|id_rsa|id_ed25519|\.env",
    re.IGNORECASE,
)


def extract_shell_commands(config: str) -> list[str]:
    """Shell blocks from a Jenkins config.xml or a Jenkinsfile snippet."""
    text = config or ""
    found: list[str] = []
    for match in re.finditer(r"<command>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</command>", text, re.S):
        command = unescape(match.group(1)).strip()
        if command and command not in found:
            found.append(command)
    if not found:
        for match in re.finditer(r"sh\s+'''(.*?)'''|sh\s+\"\"\"(.*?)\"\"\"", text, re.S):
            command = (match.group(1) or match.group(2) or "").strip()
            if command and command not in found:
                found.append(command)
    return found[:20]


_START = re.compile(r"\bdocker\s+run\b|\bdocker\s+compose\s+up\b|\bdocker-compose\s+up\b", re.IGNORECASE)


def is_consumer_start(command: str) -> bool:
    """True when this Jenkins shell block is what starts another consumer."""
    return bool(_START.search(command or ""))


def replay_block_reason(command: str, observed: list[str]) -> str | None:
    """None when this exact Jenkins command may be replayed on the VM."""
    if command not in observed:
        return "This command was not in the Jenkins pipeline for this run."
    if _BLOCKED.search(command):
        return "This pipeline command is blocked and will not be run on the VM."
    return None
