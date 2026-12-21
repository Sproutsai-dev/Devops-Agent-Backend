"""Learning from past conversations: every answered question is scored by what happened next, and the next similar
question is planned with that history in front of Claude.

What is recorded (collection ``turn_outcomes``, one document per decision):

  * the question (secrets redacted, the console's wrapper text removed), the intent, the targets, the tools and the
    first lines of the answer;
  * the signals that came after it, each with a weight:

      explicit   thumbs_up +3, thumbs_down -3 (with the person's note: what was wrong, what they expected)
      implicit   choice_picked 0 (the agent needed help, the pick is remembered by choice memory)
                 choice_rejected -1 ("None of these")
                 review_confirmed +1, review_changed -1 (with the note)
                 approval_rejected -1
                 run_succeeded +2, run_failed -1, run_aborted -1
                 correction -2 (the next message says "no, I meant ...", "that's wrong", ...)
                 rephrased -1 (the next message asks the same thing again in other words, within 10 minutes)
                 thanked +1 (the next message says "thanks", "perfect", "that worked", ...)

  * a score: the sum of the weights, each halved every ``LEARNING_HALF_LIFE_DAYS`` (30) so the agent follows how
    the system and the team work now, not how they worked months ago.

How it is used for the next question (``recall_for_question``):

  * "Similar questions that went well": up to 3 earlier questions with a positive score that share words (synonyms
    included) with this one, with how they were handled (intent, targets, tools, the start of the answer);
  * "Corrections from people": up to 3 similar questions with a negative score, with what the agent did and what the
    person said was wrong;
  * "Team vocabulary": what people picked on earlier choice cards for questions with these words.

The block is a hint for Claude, never a rule: the snapshot and the person's own words win, a target must still be in
the snapshot, and every safety check, tier and approval stays exactly as it is. A store error never blocks a question.

``stats`` gives the day-by-day accuracy (share of rated or judged answers that were good) so improvement is visible.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from app.decide.store import DocStore, VersionConflict, default_store, now_iso

logger = logging.getLogger(__name__)

TURNS = "turn_outcomes"
MAX_SIGNALS = 30
MAX_NOTE = 500
FOLLOWUP_WINDOW = timedelta(minutes=10)

WEIGHTS: dict[str, float] = {
    "thumbs_up": 3.0,
    "thumbs_down": -3.0,
    "choice_picked": 0.0,
    "choice_rejected": -1.0,
    "review_confirmed": 1.0,
    "review_changed": -1.0,
    "approval_rejected": -1.0,
    "run_succeeded": 2.0,
    "run_failed": -1.0,
    "run_aborted": -1.0,
    "correction": -2.0,
    "rephrased": -1.0,
    "thanked": 1.0,
}
# One vote per person per decision for these; a new vote replaces the old one.
EXPLICIT = {"thumbs_up", "thumbs_down"}
# A run reports its end once; a later report replaces the earlier one (aborted after failed, and so on).
RUN_END = {"run_succeeded", "run_failed", "run_aborted"}

GOOD_AT = 1.5
BAD_AT = -1.5
MIN_SIMILARITY = 0.34

_CORRECTION = re.compile(
    r"^\s*(no\b|nope\b|wrong\b|incorrect\b|not (that|this|what i)\b|that'?s (wrong|not|incorrect)\b|that is (wrong|not)\b|"
    r"i (meant|mean|said|asked)\b|actually\b|you (got|picked|chose|used) the wrong\b|wrong (service|server|job|one|vm|machine|answer)\b)",
    re.I,
)
_THANKS = re.compile(r"^\s*(thanks|thank you|thx|great|perfect|awesome|nice|good job|that worked|it worked|works now|correct|exactly)\b[\s!.]*", re.I)
_WRAPPERS = (
    re.compile(r"\n\n\(Earlier in this chat you asked the person[\s\S]*$"),
    re.compile(r"\n\nYou already asked for more context several times[\s\S]*$"),
)


def half_life_days() -> float:
    try:
        return max(1.0, float(os.environ.get("LEARNING_HALF_LIFE_DAYS", "30")))
    except ValueError:
        return 30.0


def enabled() -> bool:
    return os.environ.get("AGENT_CHAT_LEARNING", "on").lower() not in {"off", "0", "false", "no"}


def _store(store: Optional[DocStore]) -> DocStore:
    return store or default_store()


def _parse(ts: Any) -> Optional[datetime]:
    try:
        value = datetime.fromisoformat(str(ts))
    except (TypeError, ValueError):
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def clean_question(text: Any) -> str:
    """The person's own words: the console's wrapper text, attached file bodies and secrets are removed."""
    from app.decide.knowledge import redact

    value = str(text or "").split("\nAttached file:")[0]
    for pattern in _WRAPPERS:
        value = pattern.sub("", value)
    value = value.replace("\n\nMore context from the person: ", " | more context: ")
    return redact(re.sub(r"[ \t]+", " ", value).strip())[:1200]


def tokens(text: str) -> list[str]:
    from app.decide.knowledge import _tokens

    return sorted(set(_tokens(text)))


def similarity(question: str, other_tokens: list[str]) -> float:
    """Overlap of the question's words (synonyms at a lower weight) with a stored question's words, 0..1."""
    from app.decide.knowledge import expand_query

    weights = expand_query(question)
    if not weights or not other_tokens:
        return 0.0
    own = [w for w, v in weights.items() if v >= 1.0]
    other = set(other_tokens)
    hit = sum(v for w, v in weights.items() if w in other)
    return hit / math.sqrt(max(1, len(own)) * max(1, len(other)))


def _decayed(signals: list[dict[str, Any]], now: Optional[datetime] = None) -> float:
    now = now or datetime.now(timezone.utc)
    life = half_life_days()
    total = 0.0
    for sig in signals:
        at = _parse(sig.get("at")) or now
        age = max(0.0, (now - at).total_seconds() / 86400.0)
        total += float(sig.get("weight") or 0.0) * (0.5 ** (age / life))
    return round(total, 3)


def _verdict(score: float) -> str:
    if score >= GOOD_AT:
        return "good"
    if score <= BAD_AT:
        return "bad"
    return "unknown"


def _targets(decision: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for res in decision.get("resolutions") or []:
        chosen = (res or {}).get("chosen") or {}
        if res.get("kind") and chosen.get("name"):
            out[str(res["kind"])] = str(chosen["name"])[:120]
    slots = decision.get("slots") or {}
    for key in ("service", "env", "live_service"):
        if slots.get(key) and key not in out:
            out[key] = str(slots[key])[:120]
    return out


def _tools(decision: dict[str, Any]) -> list[str]:
    shown = []
    for step in decision.get("steps") or []:
        tool = str(step.get("tool") or "")
        if not tool:
            continue
        shown.append(f"{tool}:{step['job']}" if step.get("job") else tool)
    return shown[:8]


# Recording ------------------------------------------------------------------------------------------------------


def observe_decision(store: Optional[DocStore], decision: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Write (or refresh) the record of one answered question. Signals already on it are kept."""
    if not enabled() or not decision.get("id"):
        return None
    try:
        db = _store(store)
        existing = db.get(TURNS, decision["id"]) or {}
        question = clean_question(decision.get("question"))
        signals = list(existing.get("signals") or [])
        score = _decayed(signals)
        body = {
            "chat_id": decision.get("chat_id", ""),
            "user": decision.get("requested_by", ""),
            "question": question,
            "tokens": tokens(question),
            "intent": decision.get("intent", ""),
            "kind": decision.get("kind", ""),
            "status": decision.get("status", ""),
            "planner": decision.get("planner", ""),
            "planner_note": str(decision.get("planner_note") or "")[:200],
            "explain_only": bool(decision.get("explain_only")),
            "confidence": int(decision.get("confidence") or 0),
            "targets": _targets(decision),
            "tools": _tools(decision),
            "reply_head": clean_question(decision.get("reply") or "")[:400],
            "asked": bool(decision.get("ask")),
            "signals": signals,
            "score": score,
            "verdict": _verdict(score),
            "asked_at": existing.get("asked_at") or now_iso(),
            "last_signal_at": existing.get("last_signal_at") or "",
        }
        return db.put(TURNS, decision["id"], body)
    except Exception as exc:  # learning is a hint; it never blocks an answer
        logger.info("turn outcome not saved error=%s", type(exc).__name__)
        return None


def add_signal(
    store: Optional[DocStore],
    decision_id: str,
    kind: str,
    by: str = "",
    note: str = "",
    source: str = "",
) -> Optional[dict[str, Any]]:
    """Attach one signal to a recorded question and recompute its score. Unknown decisions are ignored."""
    if not enabled() or not decision_id or kind not in WEIGHTS:
        return None
    try:
        db = _store(store)
        for _ in range(4):
            doc = db.get(TURNS, decision_id)
            if not doc:
                decision = db.get("decisions", decision_id)
                if not decision:
                    return None
                doc = observe_decision(db, decision) or db.get(TURNS, decision_id)
                if not doc:
                    return None
            try:
                return _apply_signal(db, decision_id, doc, kind, by, note, source)
            except VersionConflict:
                continue  # another signal landed at the same moment: read again and add this one on top
        return None
    except Exception as exc:
        logger.info("turn signal not saved error=%s", type(exc).__name__)
        return None


def _apply_signal(db: DocStore, decision_id: str, doc: dict[str, Any], kind: str, by: str, note: str, source: str) -> dict[str, Any]:
    signals = [s for s in doc.get("signals") or [] if isinstance(s, dict)]
    if kind in EXPLICIT:
        signals = [s for s in signals if not (s.get("type") in EXPLICIT and s.get("by") == by)]
    if kind in RUN_END:
        signals = [s for s in signals if s.get("type") not in RUN_END]
    if kind not in EXPLICIT | RUN_END and any(s.get("type") == kind and s.get("by") == by and s.get("note", "") == clean_question(note)[:MAX_NOTE] for s in signals):
        return doc  # the same implicit signal twice (a retried request) counts once
    signals.append({"type": kind, "weight": WEIGHTS[kind], "by": by, "note": clean_question(note)[:MAX_NOTE], "source": source, "at": now_iso()})
    signals = signals[-MAX_SIGNALS:]
    score = _decayed(signals)
    body = {k: v for k, v in doc.items() if k not in {"_id", "id", "version", "created_at", "updated_at"}}
    body.update({"signals": signals, "score": score, "verdict": _verdict(score), "last_signal_at": now_iso()})
    return db.put(TURNS, decision_id, body, expected_version=int(doc.get("version") or 0) or None)


def feedback(store: Optional[DocStore], decision_id: str, rating: str, by: str, note: str = "") -> Optional[dict[str, Any]]:
    """A person rated an answer: up or down, with an optional note on what was wrong."""
    kind = {"up": "thumbs_up", "down": "thumbs_down"}.get((rating or "").lower())
    if not kind:
        raise ValueError("rating must be up or down")
    return add_signal(store, decision_id, kind, by=by, note=note, source="person")


def followup_signal(previous: dict[str, Any], question: str, now: Optional[datetime] = None) -> Optional[str]:
    """What the person's next message says about the previous answer: correction, rephrased, thanked or nothing.

    Only a direct answer or a plan is judged. A choice card or a question back to the person expects a reply, and a
    planner that did not answer (model busy) is not the agent's mistake, so a repeat after it is not "rephrased".
    """
    if not previous or previous.get("kind") not in {"reply", "plan", "explain"} or previous.get("asked"):
        return None
    if "did not answer" in str(previous.get("planner_note") or "") or "did not answer" in str(previous.get("reply_head") or ""):
        return None
    now = now or datetime.now(timezone.utc)
    at = _parse(previous.get("asked_at"))
    if at is None or now - at > FOLLOWUP_WINDOW:
        return None
    text = (question or "").strip()
    if not text:
        return None
    if _CORRECTION.search(text):
        return "correction"
    if _THANKS.fullmatch(text) or (_THANKS.match(text) and len(text) < 60):
        return "thanked"
    mine = tokens(clean_question(text))
    theirs = list(previous.get("tokens") or [])
    if len(mine) >= 2 and len(theirs) >= 2 and clean_question(text).lower() != str(previous.get("question") or "").lower():
        overlap = len(set(mine) & set(theirs)) / len(set(mine) | set(theirs))
        if overlap >= 0.6:
            return "rephrased"
    return None


def observe_followup(store: Optional[DocStore], chat_id: str, question: str, by: str = "", now: Optional[datetime] = None) -> Optional[str]:
    """Judge the chat's previous answer by this new message. Returns the signal recorded, if any."""
    if not enabled() or not chat_id:
        return None
    try:
        db = _store(store)
        rows = db.find(TURNS, {"chat_id": chat_id}, sort_key="asked_at", descending=True, limit=1)
        if not rows:
            return None
        previous = rows[0]
        kind = followup_signal(previous, question, now=now)
        if kind:
            add_signal(db, str(previous.get("id")), kind, by=by, note=question if kind == "correction" else "", source="next_message")
        return kind
    except Exception as exc:
        logger.info("follow-up not judged error=%s", type(exc).__name__)
        return None


# Recall ---------------------------------------------------------------------------------------------------------


def _candidates(db: DocStore, limit: int = 600) -> list[dict[str, Any]]:
    return db.find(TURNS, {}, sort_key="asked_at", descending=True, limit=limit)


def similar(store: Optional[DocStore], question: str, exclude_chat: str = "", limit: int = 3) -> dict[str, list[dict[str, Any]]]:
    """Earlier questions like this one, split into those that went well and those people corrected."""
    good: list[tuple[float, dict[str, Any]]] = []
    bad: list[tuple[float, dict[str, Any]]] = []
    db = _store(store)
    now = datetime.now(timezone.utc)
    seen: set[str] = set()
    for row in _candidates(db):
        if not row.get("signals"):
            continue
        if exclude_chat and row.get("chat_id") == exclude_chat and row.get("question", "").lower() == clean_question(question).lower():
            continue
        sim = similarity(question, list(row.get("tokens") or []))
        if sim < MIN_SIMILARITY:
            continue
        score = _decayed(list(row.get("signals") or []), now)
        key = hashlib.sha1(str(row.get("question", "")).lower().encode()).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        if score >= GOOD_AT:
            good.append((sim * (1 + min(score, 6) / 6), {**row, "score": score, "similarity": round(sim, 2)}))
        elif score <= BAD_AT:
            bad.append((sim * (1 + min(-score, 6) / 6), {**row, "score": score, "similarity": round(sim, 2)}))
    good.sort(key=lambda kv: -kv[0])
    bad.sort(key=lambda kv: -kv[0])
    return {"good": [row for _, row in good[:limit]], "bad": [row for _, row in bad[:limit]]}


def _handled(row: dict[str, Any]) -> str:
    parts = [f"intent {row.get('intent') or row.get('kind') or '?'}"]
    if row.get("targets"):
        parts.append("targets " + ", ".join(f"{k}={v}" for k, v in sorted((row.get("targets") or {}).items())))
    if row.get("tools"):
        parts.append("tools " + ", ".join(row.get("tools") or []))
    return "; ".join(parts)


def _notes(row: dict[str, Any]) -> list[str]:
    out = []
    for sig in row.get("signals") or []:
        if sig.get("note") and float(sig.get("weight") or 0) < 0:
            out.append(f"{sig.get('type')}: {str(sig.get('note'))[:220]}")
    return out[-3:]


def vocabulary(store: Optional[DocStore], question: str, limit: int = 4) -> list[str]:
    """What people picked on choice cards for questions with these words (choice memory), net of rejections."""
    from app.decide import memory

    db = _store(store)
    words = set(memory.words(question))
    if not words:
        return []
    lines: list[tuple[int, str]] = []
    try:
        rows = db.find(memory.COLLECTION, {}, sort_key="last_at", descending=True, limit=300)
    except Exception:
        return []
    for row in rows:
        counts = row.get("words") or {}
        rejected = row.get("rejected_words") or {}
        overlap = [w for w in words if int(counts.get(w, 0)) - int(rejected.get(w, 0)) > 0]
        if not overlap:
            continue
        strength = sum(min(3, int(counts[w]) - int(rejected.get(w, 0))) for w in overlap)
        if strength < 2:
            continue
        lines.append((strength, f"- for questions with {', '.join(sorted(overlap)[:5])}: people picked {row.get('kind')} {row.get('name')} ({int(row.get('picks') or 0)} pick(s))"))
    lines.sort(key=lambda kv: -kv[0])
    return [line for _, line in lines[:limit]]


def recall_for_question(store: Optional[DocStore], question: str, chat_id: str = "") -> str:
    """The prompt block for Claude. Empty when nothing relevant was learned yet."""
    if not enabled():
        return ""
    try:
        found = similar(store, question, exclude_chat=chat_id)
        vocab = vocabulary(store, question)
    except Exception as exc:
        logger.info("chat learning not read error=%s", type(exc).__name__)
        return ""
    lines: list[str] = []
    if found["good"]:
        lines.append("Similar questions that went well before (the person confirmed, thanked, or the run succeeded):")
        for row in found["good"]:
            head = f" Answer began: {row['reply_head'][:200]!r}." if row.get("reply_head") and row.get("kind") == "reply" else ""
            lines.append(f"- {row['question'][:240]!r} -> {_handled(row)}.{head}")
    if found["bad"]:
        lines.append("Corrections from people on similar questions (do not repeat these mistakes):")
        for row in found["bad"]:
            notes = _notes(row)
            said = f" The person said: {' | '.join(notes)}." if notes else ""
            lines.append(f"- {row['question'][:240]!r} -> the agent used {_handled(row)}, and it was judged wrong.{said}")
    if vocab:
        lines.append("Team vocabulary learned from earlier choice cards:")
        lines.extend(vocab)
    if not lines:
        return ""
    lines.append(
        "These are hints from earlier chats. The person's words and the snapshot win; cite only targets that are in the "
        "snapshot; when this question differs from an earlier one, plan for this question and do not copy the old plan."
    )
    return "\n".join(lines)


# Reporting ------------------------------------------------------------------------------------------------------


def stats(store: Optional[DocStore], days: int = 14) -> dict[str, Any]:
    """Day by day: questions, how they were judged, and the accuracy (good / (good + bad))."""
    db = _store(store)
    days = max(1, min(int(days or 14), 90))
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    rows = [r for r in db.find(TURNS, {}, sort_key="asked_at", descending=True, limit=5000) if (_parse(r.get("asked_at")) or now) >= since]
    by_day: dict[str, dict[str, Any]] = {}
    signals: dict[str, int] = {}
    for row in rows:
        day = str(row.get("asked_at") or "")[:10]
        bucket = by_day.setdefault(day, {"day": day, "questions": 0, "good": 0, "bad": 0, "unjudged": 0, "asked_back": 0, "choices": 0, "fallbacks": 0})
        bucket["questions"] += 1
        verdict = _verdict(_decayed(list(row.get("signals") or []), now)) if row.get("signals") else "unknown"
        bucket["good" if verdict == "good" else "bad" if verdict == "bad" else "unjudged"] += 1
        bucket["asked_back"] += 1 if row.get("asked") else 0
        bucket["choices"] += 1 if row.get("kind") == "choice" else 0
        bucket["fallbacks"] += 1 if str(row.get("planner") or "").startswith("rules_fallback") else 0
        for sig in row.get("signals") or []:
            signals[str(sig.get("type"))] = signals.get(str(sig.get("type")), 0) + 1
    daily = []
    for day in sorted(by_day):
        b = by_day[day]
        judged = b["good"] + b["bad"]
        b["accuracy"] = round(100 * b["good"] / judged, 1) if judged else None
        daily.append(b)

    def window(lo: int, hi: int) -> Optional[float]:
        good = bad = 0
        for b in daily:
            at = _parse(b["day"] + "T00:00:00+00:00")
            if at and now - timedelta(days=hi) <= at < now - timedelta(days=lo):
                good += b["good"]
                bad += b["bad"]
        return round(100 * good / (good + bad), 1) if good + bad else None

    total_good = sum(b["good"] for b in daily)
    total_bad = sum(b["bad"] for b in daily)
    return {
        "days": days,
        "questions": len(rows),
        "good": total_good,
        "bad": total_bad,
        "accuracy": round(100 * total_good / (total_good + total_bad), 1) if total_good + total_bad else None,
        "accuracy_last_7_days": window(0, 7),
        "accuracy_previous_7_days": window(7, 14),
        "signals": signals,
        "daily": daily,
    }


def needs_attention(store: Optional[DocStore], limit: int = 50) -> list[dict[str, Any]]:
    """Answers people judged wrong, newest first, for an admin to look at (and fix the registry or the prompt)."""
    db = _store(store)
    now = datetime.now(timezone.utc)
    out = []
    for row in db.find(TURNS, {}, sort_key="last_signal_at", descending=True, limit=1000):
        score = _decayed(list(row.get("signals") or []), now)
        if score <= BAD_AT:
            out.append({k: row.get(k) for k in ("id", "chat_id", "user", "question", "intent", "kind", "targets", "tools", "reply_head", "asked_at", "last_signal_at")} | {"score": score, "notes": _notes(row)})
        if len(out) >= limit:
            break
    return out


__all__ = [
    "WEIGHTS",
    "add_signal",
    "clean_question",
    "feedback",
    "followup_signal",
    "needs_attention",
    "observe_decision",
    "observe_followup",
    "recall_for_question",
    "similar",
    "stats",
    "vocabulary",
]
