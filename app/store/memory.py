"""In-memory store used by tests and when MongoDB is not configured.

Production uses MongoDB replica set (D21). Collection names match section 13.2.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import defaultdict
from copy import deepcopy
from typing import Any

from app.store.masking import mask_obj


class MemoryStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._seq = defaultdict(int)
        self.collections: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        self._audit_prev = "sha256:genesis"

    def _id(self, prefix: str) -> str:
        with self._lock:
            self._seq[prefix] += 1
            return f"{prefix}-{self._seq[prefix]:04d}"

    def insert(self, collection: str, doc: dict[str, Any], id_field: str = "_id") -> str:
        with self._lock:
            masked = mask_obj(deepcopy(doc))
            key = masked.get(id_field) or self._id(collection[:3].upper())
            masked[id_field] = key
            if collection in {"audit_events", "approvals", "reports", "generated_files"}:
                # Append-only: the agent user cannot update or delete these (13.4).
                if key in self.collections[collection]:
                    raise PermissionError(f"{collection} is append-only")
            self.collections[collection][key] = masked
            if collection == "audit_events":
                payload = repr(sorted(masked.items()))
                digest = hashlib.sha256((self._audit_prev + payload).encode()).hexdigest()
                masked["prev_hash"] = self._audit_prev
                masked["seq"] = len(self.collections["audit_events"])
                masked["hash"] = f"sha256:{digest}"
                self._audit_prev = masked["hash"]
            return key

    def get(self, collection: str, key: str) -> dict[str, Any] | None:
        with self._lock:
            doc = self.collections[collection].get(key)
            return deepcopy(doc) if doc else None

    def find(self, collection: str, **eq) -> list[dict[str, Any]]:
        with self._lock:
            out = []
            for doc in self.collections[collection].values():
                if all(doc.get(k) == v for k, v in eq.items()):
                    out.append(deepcopy(doc))
            return out

    def update(self, collection: str, key: str, patch: dict[str, Any]) -> dict[str, Any]:
        if collection in {"audit_events", "approvals", "reports", "generated_files"}:
            raise PermissionError(f"{collection} documents cannot be updated")
        with self._lock:
            doc = self.collections[collection][key]
            doc.update(mask_obj(patch))
            return deepcopy(doc)

    def next_run_id(self) -> str:
        return self._id("R")

    def next_approval_id(self) -> str:
        return self._id("A")

    def next_report_id(self) -> str:
        return self._id("RP")

    def now(self) -> float:
        return time.time()
