"""Which pipelines a deploy order names: one service or several, each with its own environment, tag and namespace.

"deploy both sprouts frontend dev deploy and sprouts backend dev deploy pipelines" names two targets. Every target is
resolved on its own by jenkins.resolve_job, from its own part of the sentence, so neither is dropped and neither
borrows the other's words.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Optional

from app.decide.names import FILLER, leaf_words, own_words
from app.decide.slots import Slots, asks_candidate_platform, asks_software_stack, detect_env, service_labels
from app.registry.schema import Service, ServiceRegistry

_JOIN = re.compile(r",|&|\+|\n|\b(?:and|plus|along with|as well as|also|then)\b")
_NOT = re.compile(r"\b(?:not|except|excluding|without)\b")
_DEPLOY = re.compile(r"\b(?:re-?deploy|deploy)\b")
# Words that may stand between two targets of one order. Anything else ("using the frontend branch") is not a list.
_FILLER = frozenset(
    "the a an of in on at to for from by via with both all these those this that my our and plus also then along as well "
    "deploy redeploy release run build trigger pipeline pipelines job jobs jenkins service services app please "
    "dev development staging stage prod production pre preprod env environment namespace name space tag version "
    "candidate platform cp software stack".split()
) | FILLER
_ENV = r"(?:pre-?prod|prod(?:uction)?|staging|stage|dev(?:elopment)?)"
# "to staging and prod": one order for two environments. "frontend staging and prod backend" is not: a name follows.
_TWO_ENVS = re.compile(rf"\b(?:both\s+)?({_ENV})\s*(?:,|&|/|\+|\band then\b|\bthen\b|\band\b|\bas well as\b)\s*(?:(?:also|the|to|in|on)\s+)*({_ENV})\b(?=\s*(?:$|[,.;!?]|(?:and|with|tag|in|on|from|using|env\w*|please|now|pipelines?|jobs?|deploys?|too|\d)\b|\d))", re.I)
_TAG = re.compile(r"\b\d+\.\d+\.\d+\.\d+\b")
# A platform named after the last target ("... in the candidate platform namespace") counts for every target.
_TRAILING = re.compile(r"\b(?:in|on|to|under|inside|within|for)\b[^,]*$")


@dataclass
class Target:
    label: str
    slots: Slots


@dataclass
class _Span:
    start: int
    end: int
    label: str
    service: Optional[Service]
    said: str = ""  # the whole name when the sentence left a part out ("gtm frontend and backend")


def _flat(text: str) -> str:
    """Lower case, with - _ / read as spaces. The length stays the same, so positions fit the original text."""
    return re.sub(r"[-_/]", " ", text.lower())


def _words_pattern(words: list[str], gap: str) -> str:
    return r"(?<![a-z0-9])" + gap.join(re.escape(w) for w in words) + r"(?![a-z0-9])"


def _own_name(leaf: str) -> str:
    """The service part of a pipeline name: SproutsBackend-Dev-Deploy -> sproutsbackend."""
    return "".join(w for w in leaf_words(leaf) if w not in {"cp", "dev", "staging", "prod", "gke", "deploy", "build"})


def _find(flat: str, registry: ServiceRegistry, jobs: list[str]) -> Optional[list[_Span]]:
    """Every service and pipeline the sentence names, in order. None when one phrase fits two services equally."""
    found: list[_Span] = []
    for svc in registry.services.values():
        for label in service_labels(svc):
            words = _flat(label).split()
            if words:
                found += [_Span(m.start(), m.end(), " ".join(words), svc) for m in re.finditer(_words_pattern(words, r"\s*"), flat)]
    labels = {_flat(label).replace(" ", "") for svc in registry.services.values() for label in service_labels(svc)}
    for name in {tuple(own_words(j)) for j in jobs}:
        # A pipeline services.yaml does not list (Temporal-Dev-Deploy) is named by its own words.
        if name and "".join(name) not in labels and not set(name) <= FILLER:
            found += [_Span(m.start(), m.end(), " ".join(name), None) for m in re.finditer(_words_pattern(list(name), r"\s*"), flat)]
    for leaf in {j.split("/")[-1] for j in jobs}:
        words = leaf_words(leaf)
        if len(words) >= 2:
            found += [_Span(m.start(), m.end(), leaf, None) for m in re.finditer(_words_pattern(words, r"\s*"), flat)]
    # The longest name wins its words: "backend" inside "gtm backend" is not a second service.
    kept: list[_Span] = []
    for span in sorted(found, key=lambda s: (s.start - s.end, s.service is None)):
        same = next((k for k in kept if span.start < k.end and k.start < span.end), None)
        if same is None:
            kept.append(span)
        elif same.service is None and span.service is not None and _own_name(same.label) == span.label.replace(" ", ""):
            same.service = span.service  # SproutsBackend-Dev-Deploy is the "sprouts backend" service
        elif (same.start, same.end) == (span.start, span.end) and same.service and span.service and same.service.name != span.service.name:
            return None
    return sorted(kept, key=lambda s: s.start)


def _share_prefix(spans: list[_Span], registry: ServiceRegistry) -> None:
    """ "gtm frontend and backend" means the gtm backend, not the only service called just "backend"."""
    by_label = {" ".join(_flat(label).split()): svc for svc in registry.services.values() for label in service_labels(svc)}
    for before, span in zip(spans, spans[1:]):
        head, _, last = before.label.rpartition(" ")
        if before.service and head and {span.label, last} == {"backend", "frontend"}:
            span.said = f"{head} {span.label}"
            span.label = span.said
            span.service = by_label.get(span.label)


def _unknown_members(flat: str, spans: list[_Span]) -> list[_Span]:
    """The members of the list that no pipeline is named after ("foo" in "sprouts backend, foo and sprouts frontend").
    They are asked about, never dropped."""
    first = spans[0].start
    verb = max((m.end() for m in re.finditer(r"\b(?:deploy|roll ?out|run|trigger|build|release|ship|push|both)\b", flat[:first])), default=0)
    extra: list[_Span] = []
    edges = [verb, *[x for s in spans for x in (s.start, s.end)], len(flat)]
    for n in range(0, len(edges), 2):
        start, end = edges[n], edges[n + 1]
        cuts = [start, *[x for j in _JOIN.finditer(flat, start, end) for x in (j.start(), j.end())], end]
        parts = [(cuts[i], cuts[i + 1]) for i in range(0, len(cuts), 2)]
        # The piece that touches a named target belongs to that target. Every other piece is a member of its own.
        own = parts[1:] if n else parts
        own = own if n == len(edges) - 2 else own[:-1]
        for a, b in own:
            if _NOT.search(flat[start:b]):
                break
            words = [m for m in re.finditer(r"[a-z0-9]+", flat[a:b])]
            named = [m for m in words if m.group(0) not in _FILLER and len(m.group(0)) >= 3 and not m.group(0).isdigit()]
            if 1 <= len(named) <= 3 and named[-1].end() - named[0].start() == len(" ".join(m.group(0) for m in named)):
                extra.append(_Span(a + named[0].start(), a + named[-1].end(), " ".join(m.group(0) for m in named), None))
    return extra


def _last_word(span: _Span) -> str:
    return span.label.split()[-1].lower() if span.service else ""


def named_targets(slots: Slots, registry: ServiceRegistry, jobs: list[str]) -> list[Target]:
    """The targets of an order that lists several, or that excludes one. Empty when it names one target the plain way."""
    pair = _TWO_ENVS.search(slots.question)
    if pair and detect_env(pair.group(1)) != detect_env(pair.group(2)):
        return _in_each_environment(slots, registry, jobs, pair)
    return _listed(slots, registry, jobs)


def _in_each_environment(slots: Slots, registry: ServiceRegistry, jobs: list[str], pair: re.Match) -> list[Target]:
    targets: list[Target] = []
    for env in (pair.group(1), pair.group(2)):
        question = f"{slots.question[: pair.start()]}{env}{slots.question[pair.end():]}"
        one = replace(slots, question=question, env=detect_env(question))
        found = _listed(one, registry, jobs) or [Target(slots.service or "the service", one)]
        targets += [Target(f"{t.label} {env.lower()}", t.slots) for t in found]
    return targets


def _listed(slots: Slots, registry: ServiceRegistry, jobs: list[str]) -> list[Target]:
    low = slots.question.lower()
    flat = _flat(slots.question)
    spans = _find(flat, registry, jobs)
    if not spans:
        return []
    _share_prefix(spans, registry)
    spans = sorted([*spans, *_unknown_members(flat, spans)], key=lambda s: s.start)
    if len(spans) < 2:
        return []

    kept = [spans[0]]
    cuts: list[tuple[int, int]] = []
    excluded = False
    for before, span in zip(spans, spans[1:]):
        gap = flat[before.end : span.start]
        if _NOT.search(gap):
            excluded = True
            continue
        join = _JOIN.search(gap)
        if join is None and not gap.strip() and {_last_word(before), _last_word(span)} == {"backend", "frontend"}:
            join = re.compile(r"\s*").match(gap)  # "backend/frontend" and "backend frontend" are two services
        if not join or not set(re.findall(r"[a-z]+", gap)) <= _FILLER:
            return []
        cuts.append((before.end + join.start(), before.end + join.end()))
        kept.append(span)
    if len(kept) < 2 and not excluded:
        return []

    # Each target reads its own part of the sentence, from one joining word to the next.
    starts = [0, *[end for _, end in cuts]]
    ends = [*[start for start, _ in cuts], len(low)]
    for i, span in enumerate(kept):
        left_out = _NOT.search(flat, span.end, ends[i])
        if left_out:
            ends[i] = left_out.start()  # "frontend but not backend": the words after "not" are about the other one
    parts = [low[a : k.start] + k.said + low[k.end : b] if k.said else low[a:b] for a, b, k in zip(starts, ends, kept)]
    envs = [detect_env(p) for p in parts]
    stack = [asks_software_stack(p) for p in parts]
    platform = [asks_candidate_platform(p) and not s for p, s in zip(parts, stack)]
    tags = [(_TAG.search(p) or [""])[0] for p in parts]

    trailing = _TRAILING.search(low[kept[-1].end : ends[-1]])
    if asks_candidate_platform(low[: kept[0].start]) or (platform[-1] and trailing and asks_candidate_platform(trailing.group(0))):
        platform = [not s for s in stack]
    else:
        # "frontend and backend staging in cp": a part with no environment of its own takes its neighbour's.
        platform = [p or (e == "none" and not s and _neighbour(envs, platform, i, False)) for i, (p, e, s) in enumerate(zip(platform, envs, stack))]
    named_envs = list(envs)
    envs = [e if e != "none" else _neighbour(named_envs, named_envs, i, slots.env) for i, e in enumerate(envs)]
    tags = [t or _neighbour(tags, tags, i, "") for i, t in enumerate(tags)]

    targets: list[Target] = []
    seen: set[tuple[str, str]] = set()
    for span, part, env, cp, tag in zip(kept, parts, envs, platform, tags):
        name = span.service.name if span.service else span.label
        if (name, env) in seen:
            continue
        seen.add((name, env))
        if cp and env == "prod":
            env = "cp_prod"
        question = f"deploy {part.strip()}" + (" candidate platform" if cp and not asks_candidate_platform(part) else "")
        mention = next((j for j in jobs if span.service is None and j.split("/")[-1] == span.label), "")
        typed = typed_job(part, jobs)
        sub = replace(
            slots, question=question, env=env, tag=tag, job_mention=typed or mention, refers_job=False,
            service=span.service.name if span.service else "", service_candidates=[],
        )
        targets.append(Target(name, sub))
    return targets if len(targets) > 1 or excluded else []


def _neighbour(flags: list, values: list, index: int, default):
    """The value of the next part that names one, else of the closest part before."""
    empty = ("", "none", False)
    for i in [*range(index + 1, len(flags)), *range(index - 1, -1, -1)]:
        if flags[i] not in empty:
            return values[i]
    return default


def named_services(text: str, registry: ServiceRegistry) -> list[str]:
    """Every registry service the text names, in order, whatever stands between them."""
    spans = _find(_flat(text), registry, []) or []
    return list(dict.fromkeys(span.service.name for span in spans if span.service))


def typed_job(text: str, jobs: list[str]) -> str:
    """The job written as Jenkins spells it. The longest name wins, so one name inside another is not picked."""
    low = text.lower()
    hits = [j for j in jobs if j.lower() in low or (len(j.split("/")[-1]) > 6 and j.split("/")[-1].lower() in low)]
    return max(hits, key=lambda j: (len(j.split("/")[-1]), len(j)), default="")


__all__ = ["Target", "leaf_words", "named_services", "named_targets", "typed_job"]
