"""The period a question names for a log read ("last 2 hours", "5 hours logs"), in minutes.

The console's lib/log-window.ts reads the same words, clock times included. This is for the reads the backend builds itself.
"""

from __future__ import annotations

import re
from typing import Optional

DEFAULT_LOG_MINUTES = 30
MAX_LOG_MINUTES = 30 * 24 * 60  # Loki refuses a longer query

_COUNTS = {
    "a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "twelve": 12, "fifteen": 15, "twenty": 20, "thirty": 30, "couple": 2, "a couple": 2, "couple of": 2, "a couple of": 2, "few": 3, "a few": 3,
    "half": 0.5, "half a": 0.5, "half an": 0.5,
}
_COUNT = (
    r"\d{1,4}(?:\.\d{1,2})?|(?:a\s+)?couple(?:\s+of)?|(?:a\s+)?few|half(?:\s+an?)?|an?|one|two|three|four|five|six|seven|eight|nine|ten|"
    r"twelve|fifteen|twenty|thirty"
)
_UNIT = r"minutes?|mins?|hours?|hrs?|days?|weeks?|months?"
_LAST = re.compile(rf"\b(?:last|past|previous)\s+(?:({_COUNT})[\s-]*)?({_UNIT}|hr|h|m|d)\b", re.I)
# Without "last", "a day" is a rate ("3 times a day"), not a period.
_BARE = re.compile(rf"(?<![\w.-])({_COUNT.replace('|an?|', '|')})[\s-]*({_UNIT}|h)\b", re.I)
_NOT_A_PERIOD = re.compile(r"\b(every|each|after|than|takes?|took)\s+$", re.I)
_SIZE = {"m": 1, "h": 60, "d": 24 * 60, "w": 7 * 24 * 60}


def minutes_named(text: str) -> Optional[int]:
    """Minutes the words ask for, or None when they name no period."""
    match = _LAST.search(text or "") or next((m for m in _BARE.finditer(text or "") if not _NOT_A_PERIOD.search(text[: m.start()])), None)
    if match is None:
        return None
    words = re.sub(r"\s+", " ", (match.group(1) or "one").lower())
    count = _COUNTS[words] if words in _COUNTS else float(words)
    if match.group(2).lower().startswith("mo"):
        return MAX_LOG_MINUTES if count else None
    return min(max(1, round(count * _SIZE[match.group(2)[0].lower()])), MAX_LOG_MINUTES) if count else None


def log_minutes(text: str) -> int:
    return minutes_named(text) or DEFAULT_LOG_MINUTES


_LOG_COMMAND = re.compile(r"\b(docker\s+(?:container\s+)?logs|journalctl)\b", re.I)


def with_log_period(command: str, question: str) -> str:
    """A drafted docker logs or journalctl command gets the period asked for. A command the person typed is left as it is."""
    match = _LOG_COMMAND.search(command or "")
    if match is None or command in (question or "") or re.search(r"--since|--until|\s-S\b", command):
        return command
    asked = minutes_named(question)
    if asked is None and re.search(r"--tail|--lines|\s-n\b|\s-n\d", command[match.end():].split("|")[0]):
        return command
    minutes = asked or DEFAULT_LOG_MINUTES
    since = f"--since {minutes}m" if match.group(1).lower().startswith("docker") else f"--since '{minutes} minutes ago'"
    return f"{command[: match.end()]} {since}{command[match.end():]}"
