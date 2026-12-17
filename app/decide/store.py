"""Document store for decisions, chat memory, run gates, mail, and fix sessions.

Mongo when the console database is connected; an in-process store otherwise (tests and a
backend started without Key Vault). Every document is keyed by its string ``id``.
"""

from __future__ import annotations

import copy
import logging
import threading
from datetime import datetime, timezone
from typing import Any, Optional, Protocol

logger = logging.getLogger(__name__)

# Collections owned by the decision service. They are not reachable through the generic /store routes.
DECIDE_COLLECTIONS = frozenset(
    {"chat_context", "decisions", "run_gates", "approval_tokens_v2", "mail_outbox", "remediations", "counters"}
)


class VersionConflict(Exception):
    """A write named a version that is no longer current."""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class DocStore(Protocol):
    def get(self, collection: str, doc_id: str) -> Optional[dict[str, Any]]: ...

    def put(self, collection: str, doc_id: str, doc: dict[str, Any], expected_version: Optional[int] = None) -> dict[str, Any]: ...

    def find(self, collection: str, filt: dict[str, Any], sort_key: str = "", descending: bool = False, limit: int = 0) -> list[dict[str, Any]]: ...

    def claim(self, collection: str, doc_id: str, expect: dict[str, Any], fields: dict[str, Any]) -> bool: ...

    def next_id(self, prefix: str) -> str: ...


def _lookup(doc: Any, key: str) -> Any:
    """Dotted keys read nested fields, as in a Mongo filter."""
    for part in key.split("."):
        if not isinstance(doc, dict):
            return None
        doc = doc.get(part)
    return doc


def _matches(doc: dict[str, Any], filt: dict[str, Any]) -> bool:
    for key, value in filt.items():
        if _lookup(doc, key) != value:
            return False
    return True


class MemoryDocStore:
    """Thread-safe dictionaries. Same contract as the Mongo store."""

    def __init__(self) -> None:
        self._data: dict[str, dict[str, dict[str, Any]]] = {}
        self._lock = threading.RLock()
        self._seq: dict[str, int] = {}

    def get(self, collection: str, doc_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._data.get(collection, {}).get(doc_id)
            return copy.deepcopy(row) if row else None

    def put(self, collection: str, doc_id: str, doc: dict[str, Any], expected_version: Optional[int] = None) -> dict[str, Any]:
        with self._lock:
            rows = self._data.setdefault(collection, {})
            current = rows.get(doc_id)
            current_version = int((current or {}).get("version") or 0)
            if expected_version is not None and expected_version != current_version:
                raise VersionConflict(f"{collection}/{doc_id} is at version {current_version}")
            body = copy.deepcopy(doc)
            body["id"] = doc_id
            body["version"] = current_version + 1
            body["updated_at"] = now_iso()
            body.setdefault("created_at", (current or {}).get("created_at") or body["updated_at"])
            rows[doc_id] = body
            return copy.deepcopy(body)

    def find(self, collection: str, filt: dict[str, Any], sort_key: str = "", descending: bool = False, limit: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            rows = [copy.deepcopy(r) for r in self._data.get(collection, {}).values() if _matches(r, filt)]
        if sort_key:
            rows.sort(key=lambda r: str(r.get(sort_key) or ""), reverse=descending)
        return rows[:limit] if limit else rows

    def claim(self, collection: str, doc_id: str, expect: dict[str, Any], fields: dict[str, Any]) -> bool:
        """Compare-and-set: apply ``fields`` only while every ``expect`` value still holds."""
        with self._lock:
            row = self._data.get(collection, {}).get(doc_id)
            if not row or not _matches(row, expect):
                return False
            row.update(copy.deepcopy(fields))
            row["version"] = int(row.get("version") or 0) + 1
            row["updated_at"] = now_iso()
            return True

    def next_id(self, prefix: str) -> str:
        with self._lock:
            self._seq[prefix] = self._seq.get(prefix, 0) + 1
            return f"{prefix}-{self._seq[prefix]:04d}"


class MongoDocStore:
    """The console database. Writes are atomic per document."""

    def __init__(self, db: Any) -> None:
        self.db = db

    def get(self, collection: str, doc_id: str) -> Optional[dict[str, Any]]:
        row = self.db[collection].find_one({"id": doc_id})
        if row:
            row.pop("_id", None)
        return row

    def put(self, collection: str, doc_id: str, doc: dict[str, Any], expected_version: Optional[int] = None) -> dict[str, Any]:
        body = {k: v for k, v in doc.items() if k not in {"_id", "version", "created_at"}}
        body["id"] = doc_id
        body["updated_at"] = now_iso()
        if expected_version is None:
            result = self.db[collection].find_one_and_update(
                {"id": doc_id},
                {"$set": body, "$inc": {"version": 1}, "$setOnInsert": {"created_at": body["updated_at"]}},
                upsert=True,
                return_document=True,
            )
        else:
            query: dict[str, Any] = {"id": doc_id}
            if expected_version == 0:
                query["version"] = {"$exists": False}
                existing = self.db[collection].find_one({"id": doc_id})
                if existing is not None:
                    raise VersionConflict(f"{collection}/{doc_id} already exists")
                self.db[collection].insert_one({**body, "version": 1, "created_at": body["updated_at"]})
                result = self.db[collection].find_one({"id": doc_id})
            else:
                query["version"] = expected_version
                result = self.db[collection].find_one_and_update(
                    query, {"$set": body, "$inc": {"version": 1}}, return_document=True
                )
                if result is None:
                    raise VersionConflict(f"{collection}/{doc_id} changed")
        result = dict(result or {})
        result.pop("_id", None)
        return result

    def find(self, collection: str, filt: dict[str, Any], sort_key: str = "", descending: bool = False, limit: int = 0) -> list[dict[str, Any]]:
        cursor = self.db[collection].find(filt)
        if sort_key:
            cursor = cursor.sort(sort_key, -1 if descending else 1)
        if limit:
            cursor = cursor.limit(limit)
        rows = []
        for row in cursor:
            row.pop("_id", None)
            rows.append(row)
        return rows

    def claim(self, collection: str, doc_id: str, expect: dict[str, Any], fields: dict[str, Any]) -> bool:
        result = self.db[collection].update_one(
            {"id": doc_id, **expect}, {"$set": {**fields, "updated_at": now_iso()}, "$inc": {"version": 1}}
        )
        return bool(result.modified_count)

    def next_id(self, prefix: str) -> str:
        row = self.db["counters"].find_one_and_update(
            {"id": prefix}, {"$inc": {"seq": 1}}, upsert=True, return_document=True
        )
        return f"{prefix}-{int(row['seq']):04d}"


_default: Optional[DocStore] = None
_default_lock = threading.Lock()


def default_store() -> DocStore:
    """Mongo when connected, memory otherwise. Chosen once per process."""
    global _default
    with _default_lock:
        if _default is None:
            try:
                from app.store.mongo_client import database

                db = database()
            except Exception:
                db = None
            if db is not None:
                _default = MongoDocStore(db)
            else:
                logger.info("decision store using process memory: the console database is not connected")
                _default = MemoryDocStore()
        return _default


def set_default_store(store: Optional[DocStore]) -> None:
    """Tests swap the store; None returns to auto selection."""
    global _default
    with _default_lock:
        _default = store
