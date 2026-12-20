"""Single-use grants: the only way an agent-loop write reaches the console's connectors.

When an admin approves the write steps of a loop round (or pre-approves a rollback with a deploy), one grant is issued
per write step. The grant holds a hash of exactly that step (tool, job, args). The console's internal execute route
refuses any non-read step unless the backend consumes a grant whose hash matches the step it is about to run, and a
grant can be consumed once. So the loop cannot run a write nobody approved, cannot change a step after approval, and
cannot run an approved step twice.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any, Optional

from app.decide.store import DocStore, default_store, now_iso

COLLECTION = "agent_grants"


def step_hash(step: dict[str, Any]) -> str:
    body = {
        "tool": str(step.get("tool") or ""),
        "job": str(step.get("job") or ""),
        "args": {str(k): str(v) for k, v in sorted((step.get("args") or {}).items()) if not str(k).startswith("_")},
    }
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def issue(store: Optional[DocStore], loop_id: str, step: dict[str, Any], approved_by: str, reason: str = "approved") -> str:
    db = store or default_store()
    grant_id = f"G-{secrets.token_urlsafe(18)}"
    db.put(
        COLLECTION,
        grant_id,
        {
            "loop_id": loop_id,
            "step_hash": step_hash(step),
            "tool": step.get("tool", ""),
            "approved_by": approved_by,
            "reason": reason,
            "used": False,
            "issued_at": now_iso(),
        },
    )
    return grant_id


def consume(store: Optional[DocStore], grant_id: str, step: dict[str, Any]) -> tuple[bool, str]:
    """(ok, reason). Marks the grant used only when it matches the step exactly."""
    db = store or default_store()
    if not grant_id:
        return False, "a change from the agent loop needs an admin's grant, and none was given"
    grant = db.get(COLLECTION, grant_id)
    if not grant:
        return False, "unknown grant"
    if grant.get("used"):
        return False, "this grant was already used; an approved step runs once"
    if grant.get("step_hash") != step_hash(step):
        return False, "the step differs from the one the admin approved"
    if not db.claim(COLLECTION, grant_id, {"used": False}, {"used": True, "used_at": now_iso()}):
        return False, "this grant was already used; an approved step runs once"
    return True, f"approved by {grant.get('approved_by') or 'an admin'}"


def revoke_loop(store: Optional[DocStore], loop_id: str) -> int:
    """Abort: every unused grant of a loop stops working."""
    db = store or default_store()
    count = 0
    for grant in db.find(COLLECTION, {"loop_id": loop_id, "used": False}):
        if db.claim(COLLECTION, grant["id"], {"used": False}, {"used": True, "revoked": True, "used_at": now_iso()}):
            count += 1
    return count
