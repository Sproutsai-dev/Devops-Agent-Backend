"""Learning from past runs: what worked and what failed, per incident type, reused in the next plan.

Every finished agent loop (fix, investigation, deploy watch) and every finished console run is written here as a
lesson under an incident type such as ``alert:HighErrorRate:sptsbackend`` or ``jenkins:build_failed:sprouts-prod-deploy``.
A lesson counts, for each action the agent took, how often it worked and how often it failed, and keeps the causes
that were found. The next time the same kind of incident comes in:

  * the loop's prompt gets a short "Past runs" block (actions that worked first, actions to avoid);
  * the planner's prompt gets the same block for a question about the same service;
  * an action that failed at least twice and never worked for this incident type gets its confidence capped below the
    review threshold, so a person reviews it before an admin can approve it.

Lessons only inform the plan. They never approve, run or skip anything, and a store error never blocks a run.
The collection is ``incident_lessons`` in the console's MongoDB (process memory when Mongo is not connected).
"""

from __future__ import annotations

import hashlib
import logging
import re
from typing import Any, Iterable, Optional

from app.decide.store import DocStore, default_store, now_iso

logger = logging.getLogger(__name__)

COLLECTION = "incident_lessons"
MAX_ACTIONS = 60
MAX_CAUSES = 12
# An action that failed this many times for an incident type, and never worked, is capped below the review threshold.
AVOID_AFTER = 2
_GENERIC_KEY_PARTS = {"-", "alert", "jenkins", "deploy", "step", "error", "build_failed", "workflow", "run", "vm", "obs", "logs", "azure", "aws"}
_SAFE_ARG_KEYS = {"machine", "service", "command", "action", "targets", "tag", "TAG", "group", "operation", "query", "name", "type", "region", "job"}


def _slug(value: Any, limit: int = 60) -> str:
    text = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(value or "").strip()).strip("-")
    return text[:limit]


def normalize(text: Any) -> str:
    """Numbers, ids and hashes become # so 'build 812 failed' and 'build 813 failed' are the same lesson."""
    value = str(text or "").lower()
    value = re.sub(r"\b[0-9a-f]{12,}\b", "#", value)
    value = re.sub(r"\d+", "#", value)
    return re.sub(r"\s+", " ", value).strip()[:300]


def incident_type(source: dict[str, Any]) -> str:
    """The key lessons are stored under. Works for an alert, a failed build, a failed step and a deploy watch."""
    kind = str(source.get("kind") or "")
    service = _slug(source.get("service") or (source.get("args") or {}).get("service") or "")
    if kind == "alert" or source.get("alertname"):
        return f"alert:{_slug(source.get('alertname') or source.get('title') or 'alert')}:{service or '-'}"
    if kind == "build" or (source.get("system") == "jenkins" and source.get("job")):
        return f"jenkins:build_failed:{_slug(source.get('job'), 120)}"
    if kind == "deploy":
        return f"deploy:{service or '-'}"
    system = _slug(source.get("system") or source.get("tool") or "step")
    error_class = _slug(source.get("error_class") or source.get("class") or "error")
    return f"{system}:{error_class}:{service or '-'}"


def _action_sig(step: dict[str, Any]) -> tuple[str, dict[str, str]]:
    args = {k: str(v)[:300] for k, v in (step.get("args") or {}).items() if k in _SAFE_ARG_KEYS and v not in (None, "")}
    if step.get("job"):
        args["job"] = str(step["job"])[:200]
    shown = f"{step.get('tool', '')} " + " ".join(f"{k}={normalize(v) if k == 'command' else v}" for k, v in sorted(args.items()))
    return hashlib.sha1(shown.encode()).hexdigest()[:16], args


def _store(store: Optional[DocStore]) -> DocStore:
    return store or default_store()


def record(
    store: Optional[DocStore],
    incident: dict[str, Any],
    actions: Iterable[dict[str, Any]],
    outcome: str,
    cause: str = "",
    source: str = "agent",
    remediation_id: str = "",
) -> Optional[dict[str, Any]]:
    """Write one finished run into the lesson for its incident type.

    actions: the steps that ran, each with tool, job, args and ok (True: it did what it should, checks included).
    outcome: fixed | not_fixed | stopped | healthy | rolled_back | succeeded | failed.
    """
    try:
        db = _store(store)
        key = incident_type(incident)
        doc = db.get(COLLECTION, key) or {
            "kind": key.split(":", 1)[0],
            "service": _slug(incident.get("service") or ""),
            "runs": 0,
            "fixed": 0,
            "outcomes": {},
            "causes": {},
            "actions": {},
        }
        body = {k: v for k, v in doc.items() if k not in {"_id", "version", "created_at", "updated_at"}}
        body["runs"] = int(body.get("runs") or 0) + 1
        if outcome in {"fixed", "healthy", "succeeded"}:
            body["fixed"] = int(body.get("fixed") or 0) + 1
        outcomes = dict(body.get("outcomes") or {})
        outcomes[outcome] = int(outcomes.get(outcome, 0)) + 1
        body["outcomes"] = outcomes
        if cause:
            causes = dict(body.get("causes") or {})
            sig = hashlib.sha1(normalize(cause).encode()).hexdigest()[:12]
            row = dict(causes.get(sig) or {"text": cause[:400], "count": 0})
            row["count"] = int(row.get("count", 0)) + 1
            row["text"] = cause[:400]
            row["last_outcome"] = outcome
            causes[sig] = row
            body["causes"] = dict(sorted(causes.items(), key=lambda kv: -int(kv[1].get("count", 0)))[:MAX_CAUSES])
        table = dict(body.get("actions") or {})
        for step in actions:
            if not step.get("tool"):
                continue
            sig, args = _action_sig(step)
            row = dict(table.get(sig) or {"tool": step.get("tool"), "args": args, "worked": 0, "failed": 0, "tier": step.get("tier", "T0")})
            if step.get("ok"):
                row["worked"] = int(row.get("worked", 0)) + 1
            else:
                row["failed"] = int(row.get("failed", 0)) + 1
                if step.get("error"):
                    row["last_error"] = str(step.get("error"))[:300]
            row["last_at"] = now_iso()
            row["last_outcome"] = outcome
            table[sig] = row
        body["actions"] = dict(sorted(table.items(), key=lambda kv: -(int(kv[1].get("worked", 0)) + int(kv[1].get("failed", 0))))[:MAX_ACTIONS])
        body["last_outcome"] = outcome
        body["last_source"] = source
        if remediation_id:
            body["last_remediation_id"] = remediation_id
        body["last_at"] = now_iso()
        return db.put(COLLECTION, key, body)
    except Exception as exc:  # lessons are a hint; a store error never blocks a run
        logger.info("lesson not saved error=%s", type(exc).__name__)
        return None


def recall(store: Optional[DocStore], incident: dict[str, Any], limit: int = 5) -> dict[str, Any]:
    """What earlier runs of the same incident type learned. Falls back to the same kind on other services."""
    try:
        db = _store(store)
        key = incident_type(incident)
        doc = db.get(COLLECTION, key)
        related: list[dict[str, Any]] = []
        if not doc:
            # Same alert or failure class on another service: weaker, but still worth showing.
            prefix = ":".join(key.split(":")[:2])
            related = [row for row in db.find(COLLECTION, {"kind": key.split(":", 1)[0]}, sort_key="last_at", descending=True, limit=50) if str(row.get("id", "")).startswith(prefix + ":")][:2]
        rows = [doc] if doc else related
    except Exception as exc:
        logger.info("lessons not read error=%s", type(exc).__name__)
        return {"key": "", "runs": 0, "worked": [], "avoid": [], "causes": [], "exact": False}
    worked: list[dict[str, Any]] = []
    avoid: list[dict[str, Any]] = []
    causes: list[dict[str, Any]] = []
    runs = fixed = 0
    for row in rows:
        runs += int(row.get("runs") or 0)
        fixed += int(row.get("fixed") or 0)
        for action in (row.get("actions") or {}).values():
            item = {"tool": action.get("tool"), "args": action.get("args") or {}, "worked": int(action.get("worked", 0)), "failed": int(action.get("failed", 0)), "last_error": action.get("last_error", "")}
            if item["worked"] > item["failed"]:
                worked.append(item)
            elif item["failed"] >= 1 and item["worked"] == 0:
                avoid.append(item)
        causes.extend(sorted((row.get("causes") or {}).values(), key=lambda c: -int(c.get("count", 0)))[:3])
    worked.sort(key=lambda a: -(a["worked"] - a["failed"]))
    avoid.sort(key=lambda a: -a["failed"])
    return {
        "key": key,
        "exact": bool(doc),
        "runs": runs,
        "fixed": fixed,
        "worked": worked[:limit],
        "avoid": avoid[:limit],
        "causes": causes[:3],
    }


def _shown(action: dict[str, Any]) -> str:
    args = ", ".join(f"{k}={v}" for k, v in sorted((action.get("args") or {}).items()))
    return f"{action.get('tool')}({args})"


def prompt_block(lessons: dict[str, Any]) -> str:
    """A short block for Claude's prompt. Empty when nothing was learned yet."""
    if not lessons or not lessons.get("runs"):
        return ""
    scope = "this incident type" if lessons.get("exact") else "the same kind of incident on other services"
    lines = [f"Past runs of {scope} ({lessons['key']}): {lessons['runs']} run(s), {lessons.get('fixed', 0)} ended fixed or healthy."]
    for cause in lessons.get("causes") or []:
        lines.append(f"- cause found before ({cause.get('count')}x): {str(cause.get('text'))[:200]}")
    for action in lessons.get("worked") or []:
        lines.append(f"- worked {action['worked']}x, failed {action['failed']}x: {_shown(action)}")
    for action in lessons.get("avoid") or []:
        err = f" (last error: {str(action.get('last_error'))[:120]})" if action.get("last_error") else ""
        lines.append(f"- AVOID, failed {action['failed']}x and never worked: {_shown(action)}{err}")
    lines.append("Prefer what worked; do not repeat an action marked AVOID unless the evidence shows the situation changed, and then say why.")
    return "\n".join(lines)


def should_avoid(lessons: dict[str, Any], step: dict[str, Any]) -> Optional[dict[str, Any]]:
    """The lesson that says this exact action failed at least AVOID_AFTER times and never worked, or None."""
    sig, _ = _action_sig(step)
    for action in lessons.get("avoid") or []:
        other, _ = _action_sig({"tool": action.get("tool"), "args": action.get("args") or {}, "job": (action.get("args") or {}).get("job", "")})
        if other == sig and int(action.get("failed", 0)) >= AVOID_AFTER:
            return action
    return None


def list_lessons(store: Optional[DocStore], limit: int = 100) -> list[dict[str, Any]]:
    try:
        return _store(store).find(COLLECTION, {}, sort_key="last_at", descending=True, limit=limit)
    except Exception:
        return []


def learn_from_console_run(store: Optional[DocStore], run: dict[str, Any]) -> Optional[dict[str, Any]]:
    """A finished console run (deploy, operation, investigation) reported by the console."""
    steps = [s for s in run.get("steps") or [] if s.get("status") in {"succeeded", "failed"}]
    if not steps:
        return None
    failed = next((s for s in steps if s.get("status") == "failed"), None)
    service = str(run.get("service") or "")
    workflow = str(run.get("workflow") or "")
    if any(s.get("tool") == "jenkins.build" for s in steps):
        incident = {"kind": "deploy", "service": service}
    elif failed:
        incident = {"system": str(run.get("failure_system") or failed.get("tool", "step").split(".")[0]), "error_class": str(run.get("failure_class") or "error"), "service": service}
    else:
        incident = {"system": "workflow", "error_class": _slug(workflow or "run"), "service": service}
    actions = [{"tool": s.get("tool"), "job": s.get("job", ""), "args": s.get("args") or {}, "tier": s.get("tier", "T0"), "ok": s.get("status") == "succeeded", "error": (s.get("summary") or "")[:300] if s.get("status") == "failed" else ""} for s in steps]
    outcome = "succeeded" if run.get("state") == "succeeded" else "failed"
    return record(store, incident, actions, outcome, cause=str(run.get("cause") or ""), source="console")


def lessons_for_question(store: Optional[DocStore], question: str, service: str = "", limit: int = 3) -> str:
    """Lessons that fit a chat question: the named service's lessons, or lessons whose key words appear in it."""
    try:
        db = _store(store)
        rows = db.find(COLLECTION, {}, sort_key="last_at", descending=True, limit=200)
    except Exception:
        return ""
    words = {w for w in re.findall(r"[a-z0-9][a-z0-9._-]{2,}", (question or "").lower())}
    picked = []
    for row in rows:
        key = str(row.get("id") or "").lower()
        parts = set(re.split(r"[:/]", key))
        # A generic word ("jenkins", "deploy", "alert") alone never pulls in a lesson: "what is jenkins" must not
        # bring every failed job's lessons. The shared word must name the job, alert, service or error class.
        specific = (words & parts) - _GENERIC_KEY_PARTS
        if (service and row.get("service") == _slug(service)) or specific:
            picked.append(row)
        if len(picked) >= limit:
            break
    blocks = []
    for row in picked:
        key = str(row.get("id"))
        rec = recall(db, _incident_from_key(key, str(row.get("service") or "")))
        text = prompt_block(rec)
        if text:
            blocks.append(text)
    return "\n\n".join(blocks)


def _incident_from_key(key: str, service: str) -> dict[str, Any]:
    parts = key.split(":")
    if parts[0] == "alert" and len(parts) >= 2:
        return {"kind": "alert", "alertname": parts[1], "service": service}
    if parts[0] == "jenkins" and len(parts) >= 3:
        return {"kind": "build", "system": "jenkins", "job": ":".join(parts[2:])}
    if parts[0] == "deploy":
        return {"kind": "deploy", "service": service}
    return {"system": parts[0], "error_class": parts[1] if len(parts) > 1 else "error", "service": service}
