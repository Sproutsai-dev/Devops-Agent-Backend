"""How stored records are connected.

Every record names the records it belongs to in ``links``, as "collection:id" (for example "chats:chat-1a2b"). The list is
worked out here from the ids a record already carries, each time it is saved, so no caller has to remember it.
``related`` follows the links in both directions: from the id of one record it returns every record connected to it.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from collections import Counter
from typing import Any, Iterable, Optional

logger = logging.getLogger(__name__)

# collection -> {field: collection the id in that field belongs to}. A dot goes into a nested object.
RULES: dict[str, dict[str, str]] = {
    "projects": {"owner_id": "operators"},
    "chats": {"project_id": "projects", "owner_id": "operators", "run_id": "runs"},
    "messages": {"chat_id": "chats", "payload.run_id": "runs", "payload.question_id": "messages"},
    # A question or an answer is a second copy of the message with the same id.
    "questions": {"id": "messages", "chat_id": "chats"},
    "responses": {"id": "messages", "chat_id": "chats", "payload.run_id": "runs"},
    "runs": {
        "payload.run.chat_id": "chats",
        "payload.run.decision_id": "decisions",
        "payload.run.remediation_id": "remediations",
        "payload.run.watch_id": "remediations",
        "payload.run.requested_by": "operators",
        "payload.run.approved_by.userId": "operators",
    },
    "approvals": {"id": "runs"},
    "approval_tokens": {"run_id": "runs"},
    "approval_tokens_v2": {"run_id": "runs", "admin_id": "operators"},
    "run_gates": {"run_id": "runs", "decision_id": "decisions", "chat_id": "chats", "requested_by": "operators", "approved_by": "operators", "rejected_by": "operators", "aborted_by": "operators"},
    "decisions": {"chat_id": "chats", "run_id": "runs", "remediation_id": "remediations", "client_turn_id": "deployments", "requested_by": "operators", "reviewed_by": "operators"},
    "deployments": {"chat_id": "chats", "run_id": "runs"},
    "remediations": {"chat_id": "chats", "decision_id": "decisions", "trigger_id": "agent_triggers", "watch.run_id": "runs", "requested_by": "operators", "approved_by": "operators", "reviewed_by": "operators"},
    "agent_triggers": {"remediation_id": "remediations", "incident.run_id": "runs"},
    "agent_grants": {"loop_id": "remediations", "approved_by": "operators"},
    "alerts": {"remediation_ids": "remediations"},
    "incident_lessons": {"last_remediation_id": "remediations"},
    "reports": {"run_id": "runs"},
    "security_audits": {"run_id": "runs", "chat_id": "chats"},
    "emails": {"related_run_id": "runs", "notification_ids": "notifications"},
    "mail_outbox": {"ref": "runs"},
    "notifications": {"run_id": "runs"},
    "turn_outcomes": {"id": "decisions", "chat_id": "chats", "user": "operators"},
    "choice_memory": {"last_by": "operators", "last_rejected_by": "operators"},
    "chat_context": {"id": "chats", "owner": "operators"},
    "sessions": {"operator_id": "operators"},
    "users": {"id": "operators"},
    "operators": {},
    "operator_requests": {"requested_by": "operators", "decided_by": "operators"},
    "knowledge_docs": {"source": "source_snapshots"},
    "source_snapshots": {},
}

# Fields that hold a different kind of id depending on the record: (collection, field) -> {prefix: collection}.
_BY_PREFIX = {
    ("emails", "related_run_id"): {"R-": "runs", "req-": "operator_requests"},
    ("mail_outbox", "ref"): {"R-": "runs"},
    ("decisions", "client_turn_id"): {"dep-": "deployments"},
}

# Text that can name a report PDF.
_TEXTS = {"messages": ("content", "payload.report"), "responses": ("content", "payload.report"), "runs": ("payload.run.report",), "chats": ("report",)}
_PDF_LINK = re.compile(r"/api/v1/reports/([a-zA-Z0-9_.-]+\.(?:pdf|docx|xlsx|csv|md))")

# Shared by many unrelated records. They are shown, but the walk goes on through them only when it started there.
HUBS = frozenset({"operators", "users", "projects", "source_snapshots", "agent_triggers", "incident_lessons"})

# The id of these is itself a key (a session, an approval link, a write grant), so it is never shown or looked up.
SECRET_IDS = frozenset({"sessions", "approval_tokens", "approval_tokens_v2", "agent_grants"})
_SECRET_FIELDS = frozenset({"_id", "password_hash", "token", "share_token", "content_b64"})
_APPROVAL_LINK = re.compile(r"(/approvals/(?:email/)?)[A-Za-z0-9_%-]{12,}")
HIDDEN = "(hidden)"

MAX_RECORDS = 500


def _at(doc: Any, path: str) -> Any:
    for part in path.split("."):
        if not isinstance(doc, dict):
            return None
        doc = doc.get(part)
    return doc


def links_of(collection: str, doc: dict[str, Any], doc_id: str = "") -> list[str]:
    """The records this one belongs to, from the ids in it. ``doc`` may be only the changed fields."""
    rules = RULES.get(collection)
    if rules is None:
        return []
    if collection == "runs" and isinstance(doc.get("payload"), str):
        try:
            doc = {**doc, "payload": json.loads(doc["payload"])}
        except ValueError:
            return []
    found: list[str] = []
    for field, target in rules.items():
        value = (doc_id or doc.get("id")) if field == "id" else _at(doc, field)
        prefixes = _BY_PREFIX.get((collection, field))
        for item in value if isinstance(value, list) else [value]:
            if not isinstance(item, str) or not item:
                continue
            kind = next((name for prefix, name in prefixes.items() if item.startswith(prefix)), "") if prefixes else target
            if kind:
                found.append(f"{kind}:{item}")
    for field in _TEXTS.get(collection, ()):
        text = _at(doc, field)
        if isinstance(text, str):
            found += [f"reports:{name}" for name in _PDF_LINK.findall(text)]
    return list(dict.fromkeys(found))


def with_links(collection: str, update: dict[str, Any], doc_id: str = "") -> dict[str, Any]:
    """The same Mongo update, which also adds the links of the fields it sets.

    Links are added and never replaced: a chat keeps the link to each of its runs, while ``run_id`` names the last one.
    """
    fields = {k: v for k, v in (update.get("$set") or {}).items() if k != "links" or collection not in RULES}
    links = links_of(collection, fields, doc_id)
    return {**update, "$set": fields, **({"$addToSet": {"links": {"$each": links}}} if links else {})}


# Records that are already stored ---------------------------------------------------------------------------------


def _projection(collection: str) -> dict[str, int]:
    """Only the fields links come from, so runs and PDFs are not read whole."""
    return {field: 1 for field in ("id", "links", *(f for f in RULES[collection] if f != "id"), *_TEXTS.get(collection, ()))}


def link_existing(db: Any, apply: bool) -> dict[str, dict[str, int]]:
    """Add the missing links to stored records. Nothing else in a record changes, and a second run finds nothing to do."""
    report: dict[str, dict[str, int]] = {}
    for collection in RULES:
        counts = {"records": 0, "to_link": 0, "links": 0}
        for row in db[collection].find({}, _projection(collection)):
            counts["records"] += 1
            have = row.get("links") if isinstance(row.get("links"), list) else []
            missing = [link for link in links_of(collection, row) if link not in have]
            if not missing:
                continue
            counts["to_link"] += 1
            counts["links"] += len(missing)
            if apply:
                db[collection].update_one({"_id": row["_id"]}, {"$addToSet": {"links": {"$each": missing}}})
        report[collection] = counts
    return report


def link_existing_later(db: Any) -> threading.Thread:
    """At the start of the API, beside it: records written by an older version get their links."""

    def run() -> None:
        try:
            report = link_existing(db, apply=True)
            logger.info("record links added records=%d links=%d", sum(r["to_link"] for r in report.values()), sum(r["links"] for r in report.values()))
        except Exception as exc:
            logger.warning("record links not added error=%s", type(exc).__name__)

    thread = threading.Thread(target=run, name="record-links", daemon=True)
    thread.start()
    return thread


# Reading ---------------------------------------------------------------------------------------------------------


def _clean(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items() if k not in _SECRET_FIELDS}
    if isinstance(value, list):
        return [_clean(item) for item in value]
    return _APPROVAL_LINK.sub(rf"\1{HIDDEN}", value) if isinstance(value, str) else value


def _shown(collection: str, doc: dict[str, Any], brief: bool) -> dict[str, Any]:
    row = _clean({k: v for k, v in doc.items() if not brief or k in {"id", "links", "created_at", "updated_at"}})
    if collection in SECRET_IDS:
        row["id"] = HIDDEN
    return row


def related(db: Any, record_id: str, collection: str = "", brief: bool = False, limit: int = MAX_RECORDS) -> Optional[dict[str, Any]]:
    """The record with this id and every record connected to it, by collection. None when no record has the id."""
    seen: dict[str, tuple[str, dict[str, Any]]] = {}
    truncated = False

    def take(name: str, query: dict[str, Any]) -> list[str]:
        nonlocal truncated
        fresh = []
        room = limit - len(seen)
        # The ones already known can come back too, so they do not count against the limit.
        for doc in db[name].find(query, {"content_b64": 0}).limit(len(seen) + room + 1):
            ref = f"{name}:{doc.get('id')}"
            if not doc.get("id") or ref in seen:
                continue
            if len(fresh) >= room:
                truncated = True
                break
            doc["links"] = list(dict.fromkeys([*(doc.get("links") or []), *links_of(name, doc)]))
            seen[ref] = (name, doc)
            fresh.append(ref)
        return fresh

    where = [collection] if collection else [name for name in RULES if name not in SECRET_IDS]
    start = [ref for name in where if name in RULES and name not in SECRET_IDS for ref in take(name, {"id": record_id})]
    if not start:
        return None
    level = start
    asked: set[str] = set()
    while level and not truncated:
        # A shared record is shown but not followed, unless the question was about it.
        followed = [ref for ref in level if ref in start or seen[ref][0] not in HUBS]
        wanted: dict[str, list[str]] = {}
        for ref in followed:
            for link in seen[ref][1]["links"]:
                name, _, key = link.partition(":")
                if link not in seen and link not in asked and name in RULES:
                    asked.add(link)
                    wanted.setdefault(name, []).append(key)
        level = [ref for name, keys in wanted.items() for ref in take(name, {"id": {"$in": keys}})]
        # And the records that name one of these.
        if followed:
            level += [ref for name in RULES for ref in take(name, {"links": {"$in": followed}})]

    by_name: dict[str, list[dict[str, Any]]] = {}
    for ref, (name, doc) in seen.items():
        if ref not in start:
            by_name.setdefault(name, []).append(doc)
    # The saved steps of the decision graphs. The graph library writes them, under the id of the decision or the fix.
    threads = [str(doc["id"]) for name, doc in seen.values() if name in {"decisions", "remediations"}]
    steps = {name: db[name].count_documents({"thread_id": {"$in": threads}}) for name in ("graph_checkpoints", "graph_writes")} if threads else {}
    return {
        "id": record_id,
        "records": {seen[ref][0]: _shown(*seen[ref], brief=brief) for ref in start},
        "related": {name: [_shown(name, doc, brief) for doc in sorted(by_name[name], key=lambda d: str(d.get("created_at") or ""))] for name in RULES if name in by_name},
        "counts": {**{name: len(by_name[name]) for name in RULES if name in by_name}, **{name: n for name, n in steps.items() if n}},
        # Named by a record but not stored, for example because it was deleted. People the server itself acts as are left out.
        "missing": [] if truncated else sorted(link for link in asked if link not in seen and not link.startswith("operators:")),
        "truncated": truncated,
    }


def dangling(db: Any) -> Counter[str]:
    """Links to a record that is not stored, counted as "from -> to"."""
    ids: dict[str, set[str]] = {name: {str(row.get("id")) for row in db[name].find({}, {"id": 1})} for name in RULES}
    out: Counter[str] = Counter()
    for name in RULES:
        for row in db[name].find({}, _projection(name)):
            for link in _all_links(name, row):
                target, _, key = link.partition(":")
                if target != "operators" and key not in ids.get(target, set()):
                    out[f"{name} -> {target}"] += 1
    return out


def _all_links(name: str, row: dict[str, Any]) -> Iterable[str]:
    return dict.fromkeys([*(row.get("links") or []), *links_of(name, row)])
