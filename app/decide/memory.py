"""Choice memory: what people picked on earlier choice cards, used to rank the next close call.

When someone answers "Which Jenkins job?" with sprouts-prod-deploy for "deploy sprouts api to prod", the
words of that question are remembered against that pick. The next question with the same words gives
that candidate a small bonus. The bonus is capped below the gap rule (25), so memory alone can break a
near tie but can never turn a weak match into a certain one, and an exact name or a chat binding still wins.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from app.decide.rules import Candidate, Resolution, resolve
from app.decide.store import DocStore, now_iso

COLLECTION = "choice_memory"
MAX_BONUS = 20
_STOP = {
    "the", "and", "for", "with", "from", "into", "this", "that", "please", "can", "you", "what", "which",
    "show", "give", "tell", "about", "are", "was", "were", "is", "of", "to", "on", "in", "me", "my", "our",
    "a", "an", "it", "do", "does", "did", "now", "all", "any", "some",
}


def words(question: str) -> list[str]:
    return sorted({w for w in re.findall(r"[a-z0-9][a-z0-9._-]{1,}", (question or "").lower()) if w not in _STOP})


def _doc_id(kind: str, name: str) -> str:
    return f"{kind}:{name}"


def own_words(question: str) -> str:
    """The person's question without the text the console wraps around it ("More context from the person: ...",
    "(Earlier in this chat you asked ...)"), so those wrapper words are never learned as if the person typed them."""
    from app.agentic.chat_learning import clean_question

    return clean_question(question).replace(" | more context: ", " ")


def record(store: DocStore, kind: str, question: str, name: str, by: str = "") -> None:
    """Remember one answer to a choice card."""
    if not kind or not name:
        return
    doc = store.get(COLLECTION, _doc_id(kind, name)) or {"kind": kind, "name": name, "picks": 0, "words": {}}
    counts = dict(doc.get("words") or {})
    for word in words(own_words(question)):
        counts[word] = int(counts.get(word, 0)) + 1
    # Keep the 200 most used words per pick so the document stays small.
    counts = dict(sorted(counts.items(), key=lambda kv: -kv[1])[:200])
    body = {k: v for k, v in doc.items() if k not in {"_id", "id", "version", "created_at", "updated_at"}}
    body.update({"kind": kind, "name": name, "picks": int(doc.get("picks", 0)) + 1, "words": counts, "last_by": by, "last_at": now_iso()})
    store.put(COLLECTION, _doc_id(kind, name), body)


def reject(store: DocStore, kind: str, question: str, names: list[str], by: str = "") -> None:
    """"None of these": the offered names were wrong for these words. Rejections cancel earlier picks word by word,
    so a pick that people later turn down stops getting a bonus."""
    if not kind:
        return
    qwords = words(own_words(question))
    for name in names:
        if not name:
            continue
        doc = store.get(COLLECTION, _doc_id(kind, name)) or {"kind": kind, "name": name, "picks": 0, "words": {}}
        rejected = dict(doc.get("rejected_words") or {})
        for word in qwords:
            rejected[word] = int(rejected.get(word, 0)) + 1
        rejected = dict(sorted(rejected.items(), key=lambda kv: -kv[1])[:200])
        body = {k: v for k, v in doc.items() if k not in {"_id", "id", "version", "created_at", "updated_at"}}
        body.update({"kind": kind, "name": name, "rejected_words": rejected, "rejections": int(doc.get("rejections", 0)) + 1, "last_rejected_by": by, "last_at": now_iso()})
        store.put(COLLECTION, _doc_id(kind, name), body)


def bonus(store: DocStore, kind: str, question: str, name: str) -> int:
    doc = store.get(COLLECTION, _doc_id(kind, name))
    if not doc:
        return 0
    counts = doc.get("words") or {}
    rejected = doc.get("rejected_words") or {}
    overlap = [w for w in words(own_words(question)) if int(counts.get(w, 0)) - int(rejected.get(w, 0)) > 0]
    if not overlap:
        return 0
    strength = sum(min(3, int(counts[w]) - int(rejected.get(w, 0))) for w in overlap)
    return min(MAX_BONUS, 4 * strength)


def apply(store: Optional[DocStore], res: Resolution, question: str) -> Resolution:
    """Re-rank an undecided resolution with remembered picks. Certain or empty resolutions are returned as they are."""
    if store is None or res.outcome != "ask" or len(res.candidates) < 2:
        return res
    try:
        boosted: list[Candidate] = []
        changed = False
        for cand in res.candidates:
            extra = bonus(store, res.kind, question, cand.name)
            if extra:
                changed = True
                features = {**cand.features, "picked_before": extra}
                why = f"{cand.why}; picked before for similar questions" if cand.why else "picked before for similar questions"
                boosted.append(Candidate(cand.name, cand.score + extra, why, features, cand.extra))
            else:
                boosted.append(cand)
    except Exception:  # memory is a hint; a store error never blocks a decision
        return res
    if not changed:
        return res
    again = resolve(res.kind, boosted, filtered_out=res.filtered_out)
    if again.outcome == "pick":
        again.rule = "learned_preference"
    elif not again.reason:
        again.reason = res.reason
    return again
