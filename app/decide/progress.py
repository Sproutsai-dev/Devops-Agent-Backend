"""What the planner is doing right now, for the live view in the chat.

The console asks for these notes while its question is being planned. They are kept in memory only, one list per chat,
and hold fixed sentences: no question text, no snapshot and no secret.
"""

from __future__ import annotations

import threading
from contextvars import ContextVar
from itertools import count
from typing import Any

MAX_CHATS = 200
_lock = threading.Lock()
_plans: dict[str, dict[str, Any]] = {}
_seq = count(1)
_chat: ContextVar[str] = ContextVar("planning_chat", default="")


def begin(chat_id: str, key: str) -> None:
    """A new message of this chat is planned. `key` lets the console tell it from the one before."""
    with _lock:
        _plans.pop(chat_id, None)
        _plans[chat_id] = {"key": key, "notes": []}
        while len(_plans) > MAX_CHATS:
            _plans.pop(next(iter(_plans)))
    _chat.set(chat_id)


def doing(text: str, percent: int, kind: str = "info") -> None:
    """Say what happens now. Outside a planned message nothing listens, and nothing is kept."""
    with _lock:
        plan = _plans.get(_chat.get())
        if plan is not None and len(plan["notes"]) < 200:
            plan["notes"].append({"seq": next(_seq), "kind": kind, "text": text, "percent": percent})


def read(chat_id: str, after: int = 0) -> dict[str, Any]:
    with _lock:
        plan = _plans.get(chat_id) or {"key": "", "notes": []}
        return {"key": plan["key"], "notes": [n for n in plan["notes"] if n["seq"] > after]}
