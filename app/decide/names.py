"""Which pipelines the words of an order name, by covering every word of the name.

"enrichment new" is the pipeline whose name carries both words, not the shorter "enrichment". "nlp backend" is not the
sprouts backend: "nlp" is left over, so the order names something else and the person is asked. A pipeline counts even
when services.yaml does not list it (Temporal-Dev-Deploy), because its own name is enough.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from functools import lru_cache
from typing import Iterable, Optional

from app.decide.slots import CANDIDATE_PLATFORM_WORDS, compact, service_labels
from app.registry.schema import Service, ServiceRegistry

# Words of a pipeline name that say where or how it runs, not what it deploys.
_PLACE = frozenset("cp dev development staging stage prod production preprod gke deploy deployment build pipeline job".split())
# Words of an order that never name a pipeline.
FILLER = frozenset(
    "the a an of in on at to onto into for from by via with both all any each every one these those this that it its my our your me us we you i is are be and plus also then or "
    "along as well but not now asap urgently quickly immediately today again once more first new latest current newest recent last same please pls plz kindly can could would will should "
    "need want have has go ahead proceed just only so ok okay hey hi hello let lets using use up do does "
    "deploy deploying deployment deployments redeploy re release releases run rerun build builds rebuild trigger retrigger start restart execute launch kick off roll out rollout push ship promote perform "
    "pipeline pipelines job jobs jenkins service services app apps application applications server repo repository container containers module component "
    "dev development develop staging stage prod production pre preprod env environment environments namespace name names space "
    "tag tags version image digest code changes change commit branch main master "
    "stop abort cancel kill halt terminate interrupt running ongoing whole complete fully properly both "
    "candidate platform cp software stack stacks sure there here thanks thank team guys".split()
)
_COMPANY = frozenset({"sprouts", "spts", "sproutsai"})  # in half of the names, so on its own it settles nothing
_REMOVED = re.compile(r"\b\d+(?:\.\d+)+\b|\bfrom (?:the )?branch \S+|\b(?:on|from|using|of) (?:the )?\S+ branch\b|\bbranch \S+/\S+|\S+/\S+ branch\b", re.I)


def leaf_words(job: str) -> list[str]:
    """SproutsBackend-Dev-Deploy -> sprouts, backend, dev, deploy."""
    return [w.lower() for w in re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", job.split("/")[-1])]


def own_words(job: str) -> list[str]:
    """What the pipeline deploys: Enrichment-New-Dev-Deploy -> enrichment, new."""
    return [w for w in leaf_words(job) if w not in _PLACE]


@dataclass
class Match:
    job: str
    covered: frozenset[int]
    complete: bool  # every word of its name (or of one of its service's names) is in the question
    label: str = ""


@dataclass
class Named:
    """What the words settled. `best` holds the pipelines that carry the most words of the name."""

    phrase: str = ""
    best: list[Match] = field(default_factory=list)
    left_over: list[str] = field(default_factory=list)
    typo: bool = False

    @property
    def jobs(self) -> list[str]:
        return [m.job for m in self.best]


def _split(label: str) -> tuple[str, ...]:
    return tuple(re.findall(r"[a-z0-9]+", label.lower()))


def owner_of(job: str, registry: ServiceRegistry) -> Optional[Service]:
    """The registry service a pipeline deploys: listed there, or named exactly like it."""
    name = "".join(own_words(job))
    named = None
    for svc in registry.services.values():
        if job in svc.prod_deploy_jobs or job in {svc.staging_deploy_job, svc.patch_build_job, svc.staging_build_job}:
            return svc
        if named is None and name and any(compact(label) == name for label in service_labels(svc)):
            named = svc
    return named


def _alternatives(job: str, registry: ServiceRegistry) -> list[tuple[str, ...]]:
    owner = owner_of(job, registry)
    names = [tuple(own_words(job))] + ([_split(label) for label in service_labels(owner)] if owner else [])
    return [n for n in dict.fromkeys(names) if n]


def _cover(name: tuple[str, ...], tokens: list[tuple[int, str]]) -> tuple[frozenset[int], bool]:
    """The question words that are whole words of the name, also when written together or apart (auto sourcing)."""
    joined = "".join(name)
    edges, at = {0}, 0
    for word in name:
        at += len(word)
        edges.add(at)
    used: set[int] = set()
    filled: set[int] = set()
    for i in range(len(tokens)):
        piece = ""
        for j in range(i, min(i + 5, len(tokens))):
            if j > i and tokens[j][0] != tokens[j - 1][0] + 1:
                break
            piece += tokens[j][1]
            for text in (piece, piece + "s", piece[:-1] if piece.endswith("s") and len(piece) > 4 else piece):
                start = joined.find(text)
                while start != -1:
                    if start in edges and start + len(text) in edges:
                        used.update(tokens[k][0] for k in range(i, j + 1))
                        filled.update(range(start, start + len(text)))
                    start = joined.find(text, start + 1)
    return frozenset(used), len(filled) == len(joined)


@lru_cache(maxsize=4096)
def _close(word: str, known: frozenset[str]) -> str:
    """The one known word a misspelt word is close to (backnd -> backend), or ""."""
    if len(word) < 5:
        return ""
    near = sorted(((SequenceMatcher(None, word, k).ratio(), k) for k in known if len(k) >= 5), reverse=True)
    return near[0][1] if near and near[0][0] >= 0.84 else ""


def _stream(question: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", CANDIDATE_PLATFORM_WORDS.sub(" cp ", _REMOVED.sub(" . ", question or "")).lower().replace("'s ", " "))


def vocabulary(registry: ServiceRegistry, jobs: Iterable[str]) -> frozenset[str]:
    words: set[str] = set()
    for svc in registry.services.values():
        for label in service_labels(svc):
            words.update(_split(label))
            words.add(compact(label))
    for job in jobs:
        words.update(own_words(job))
        words.add("".join(own_words(job)))
    return frozenset(w for w in words if w not in _PLACE)


def name_words(question: str) -> list[tuple[int, str]]:
    return [(i, w) for i, w in enumerate(_stream(question)) if w not in FILLER and not (len(w) < 2)]


def match_names(question: str, pool: list[str], registry: ServiceRegistry, jobs: list[str]) -> Optional[Named]:
    """The pipelines of `pool` the question names. None when it names nothing at all ("deploy it again")."""
    stream = _stream(question)
    known = vocabulary(registry, jobs)
    typo = False
    words: list[tuple[int, str]] = []
    for i, word in enumerate(stream):
        # A filler word that is part of a pipeline's name counts only for the pipelines that carry it (enrichment new).
        if word not in FILLER and word not in known and word + "s" not in known and word.rstrip("s") not in known and (near := _close(word, known)):
            word, typo = near, True
        words.append((i, word))
    content = {i for i, w in words if w not in FILLER and len(w) >= 2}
    if not content - {i for i, w in words if w in _COMPANY}:
        return None

    usable = [(i, w) for i, w in words if w not in _PLACE]
    found: list[tuple[Match, int]] = []
    for job in pool:
        best: Optional[Match] = None
        for name in _alternatives(job, registry):
            covered, complete = _cover(name, usable)
            match = Match(job, covered, complete, " ".join(name))
            if covered & content and (best is None or (len(covered), complete) > (len(best.covered), best.complete)):
                best = match
        if best is not None and any(w not in _COMPANY for i, w in words if i in best.covered & content):
            found.append((best, len(best.covered)))
    top = max((n for _, n in found), default=0)
    best_matches = [m for m, n in found if n == top]
    if any(m.complete for m in best_matches):
        best_matches = [m for m in best_matches if m.complete]

    covered = frozenset().union(*[m.covered for m in best_matches]) if best_matches else frozenset()
    everywhere: set[int] = set()
    for name in {n for job in jobs for n in _alternatives(job, registry)} | {_split(label) for svc in registry.services.values() for label in service_labels(svc)}:
        everywhere |= _cover(name, usable)[0]
    touching = set(covered)
    for _ in range(3):  # the words that stand right beside the name belong to it: "frontend feature branch"
        touching |= {i for i in content if i - 1 in touching or i + 1 in touching}
    left = sorted(i for i in content - covered if words[i][1] not in _COMPANY and (i in everywhere or i in touching))
    spoken = covered | set(left) if covered else content
    phrase = " ".join(stream[i] for i in sorted(spoken))
    return Named(phrase, best_matches, [stream[i] for i in left], typo)


__all__ = ["FILLER", "Match", "Named", "leaf_words", "match_names", "name_words", "own_words", "owner_of", "vocabulary"]
