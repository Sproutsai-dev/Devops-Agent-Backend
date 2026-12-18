"""chat_context: the memory the planner reads before it scores anything.

One document per chat_id. ``messages`` in the console stays the transcript; this document
holds the last 12 turns, the bound service/job/tag/resource group/datasource/machine, the
open choice, the last decisions, and the last failure.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from app.decide.store import DocStore, VersionConflict, default_store, now_iso

MAX_TURNS = 12
MAX_TURN_CHARS = 6000  # a cost review reply keeps its figures for follow-up questions
MAX_DECISIONS = 10
BINDING_TTL = timedelta(hours=24)
BINDING_KEYS = ("service", "job", "tag", "resource_group", "datasource", "machine")
COLLECTION = "chat_context"


def empty_context(chat_id: str, owner: str = "") -> dict[str, Any]:
    return {
        "id": chat_id,
        "owner": owner,
        "version": 0,
        "turn_count": 0,
        "turns": [],
        "bindings": {key: None for key in BINDING_KEYS},
        "open_choice": None,
        "last_decisions": [],
        "last_failure": None,
    }


def _parse(ts: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(ts)
    except (TypeError, ValueError):
        return None


def binding_is_fresh(context: dict[str, Any], key: str, now: Optional[datetime] = None) -> bool:
    """A binding counts as a rule-2 match only within 24 hours and the last 12 turns."""
    binding = (context.get("bindings") or {}).get(key)
    if not binding or not binding.get("value"):
        return False
    at = _parse(binding.get("at") or "")
    now = now or datetime.now(timezone.utc)
    if at is None or now - at > BINDING_TTL:
        return False
    turn = int(binding.get("turn") or 0)
    return int(context.get("turn_count") or 0) - turn <= MAX_TURNS


class ChatContextStore:
    def __init__(self, store: Optional[DocStore] = None) -> None:
        self._store = store

    @property
    def store(self) -> DocStore:
        return self._store or default_store()

    def get(self, chat_id: str, owner: str = "") -> dict[str, Any]:
        found = self.store.get(COLLECTION, chat_id)
        if not found:
            return empty_context(chat_id, owner)
        base = empty_context(chat_id, found.get("owner") or owner)
        base.update(found)
        base["bindings"] = {**empty_context(chat_id)["bindings"], **(found.get("bindings") or {})}
        return base

    def save(self, context: dict[str, Any], expected_version: Optional[int] = None) -> dict[str, Any]:
        body = {k: v for k, v in context.items() if k not in {"version", "created_at", "updated_at"}}
        return self.store.put(COLLECTION, context["id"], body, expected_version=expected_version)

    def update(self, chat_id: str, mutate, owner: str = "", attempts: int = 4) -> dict[str, Any]:
        """Read, change, and write with the version check; retry a lost race a few times."""
        last: Exception | None = None
        for _ in range(attempts):
            context = self.get(chat_id, owner)
            version = int(context.get("version") or 0)
            mutate(context)
            try:
                return self.save(context, expected_version=version)
            except VersionConflict as exc:
                last = exc
        raise last or VersionConflict(chat_id)

    # Mutators -----------------------------------------------------------------

    @staticmethod
    def add_turn(context: dict[str, Any], role: str, text: str, run_id: str = "") -> None:
        clean = (text or "").split("\nAttached file:")[0].strip()[:MAX_TURN_CHARS]
        if "\nAttached file:" in (text or ""):
            name = (text.split("\nAttached file:", 1)[1].strip().split("\n", 1)[0] or "file").rstrip(".")
            clean = f"{clean}\n[attached: {name[:120]}]"
        turns = list(context.get("turns") or [])
        turns.append({"role": "assistant" if role == "assistant" else "user", "text": clean, "run_id": run_id, "at": now_iso()})
        context["turns"] = turns[-MAX_TURNS:]
        if role != "assistant":
            context["turn_count"] = int(context.get("turn_count") or 0) + 1

    @staticmethod
    def bind(context: dict[str, Any], key: str, value: str, source: str, decision_id: str = "", **extra: Any) -> None:
        if key not in BINDING_KEYS:
            raise ValueError(f"unknown binding {key}")
        bindings = dict(context.get("bindings") or {})
        if not value:
            bindings[key] = None
        else:
            bindings[key] = {
                "value": value,
                "source": source,
                "decision_id": decision_id,
                "at": now_iso(),
                "turn": int(context.get("turn_count") or 0),
                **extra,
            }
        context["bindings"] = bindings

    @staticmethod
    def clear_service_bindings(context: dict[str, Any]) -> None:
        """A question about a different service drops the job and tag bound to the old one."""
        bindings = dict(context.get("bindings") or {})
        for key in ("service", "job", "tag", "datasource"):
            bindings[key] = None
        context["bindings"] = bindings

    @staticmethod
    def remember_decision(context: dict[str, Any], summary: dict[str, Any]) -> None:
        rows = [row for row in (context.get("last_decisions") or []) if row.get("decision_id") != summary.get("decision_id")]
        rows.append(summary)
        context["last_decisions"] = rows[-MAX_DECISIONS:]


__all__ = [
    "BINDING_KEYS",
    "ChatContextStore",
    "VersionConflict",
    "binding_is_fresh",
    "empty_context",
]
