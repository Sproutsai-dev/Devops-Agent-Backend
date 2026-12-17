"""Confidence rules shared by every kind of choice.

100 comes from a named rule, never from a model's opinion:
  rule 1 (exact)   the question names the resource exactly;
  rule 2 (bound)   the chat already chose it and the question refers back to it;
  rule 3 (winner)  one candidate scores at least 50 and leads the next by 25 or more.
Anything else asks. Ties always ask.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional

FLOOR = 50
GAP = 25


@dataclass
class Candidate:
    name: str
    score: int
    why: str = ""
    features: dict[str, int] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Resolution:
    kind: str
    outcome: str  # pick | ask | none
    confidence: int
    rule: str
    chosen: Optional[Candidate] = None
    candidates: list[Candidate] = field(default_factory=list)
    filtered_out: list[dict[str, str]] = field(default_factory=list)
    reason: str = ""

    @property
    def certain(self) -> bool:
        return self.outcome == "pick" and self.confidence == 100

    def options(self, limit: int = 3) -> list[dict[str, Any]]:
        return [
            {"id": f"o{index + 1}", "name": c.name, "score": c.score, "why": c.why, **({"extra": c.extra} if c.extra else {})}
            for index, c in enumerate(self.candidates[:limit])
        ]

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "outcome": self.outcome,
            "confidence": self.confidence,
            "rule": self.rule,
            "chosen": self.chosen.to_dict() if self.chosen else None,
            "candidates": [c.to_dict() for c in self.candidates],
            "filtered_out": self.filtered_out,
            "reason": self.reason,
        }


def resolve(
    kind: str,
    candidates: list[Candidate],
    *,
    exact: Optional[Candidate] = None,
    bound: Optional[Candidate] = None,
    filtered_out: Optional[list[dict[str, str]]] = None,
    none_reason: str = "",
) -> Resolution:
    filtered = filtered_out or []
    ranked = sorted(candidates, key=lambda c: (-c.score, c.name))
    if exact is not None:
        return Resolution(kind, "pick", 100, "exact", exact, ranked, filtered)
    if bound is not None:
        return Resolution(kind, "pick", 100, "bound", bound, ranked, filtered)
    if not ranked:
        return Resolution(kind, "none", 0, "no_candidates", None, [], filtered, none_reason or f"Nothing matched for {kind}.")
    top = ranked[0]
    second = ranked[1].score if len(ranked) > 1 else None
    if top.score >= FLOOR and (second is None or top.score - second >= GAP):
        return Resolution(kind, "pick", 100, "clear_winner" if second is not None else "only_candidate", top, ranked, filtered)
    if second is not None and top.score == second:
        rule = "tie"
    elif top.score >= FLOOR:
        rule = "gap_below_25"
    else:
        rule = "weak_match"
    gap = top.score - (second or 0)
    confidence = min(99, 70 + gap) if top.score >= FLOOR else max(0, min(69, top.score))
    return Resolution(kind, "ask", confidence, rule, None, ranked, filtered)
