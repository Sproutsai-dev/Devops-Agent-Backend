"""Every other target a question can name: tag, machine, Grafana datasource, Azure group, build, service."""

from __future__ import annotations

import re
from typing import Any, Callable, Optional

from app.decide.rules import Candidate, Resolution, resolve
from app.decide.slots import Slots, compact
from app.registry.schema import Service, ServiceRegistry


# Service ----------------------------------------------------------------------


def resolve_service(slots: Slots, registry: ServiceRegistry, bound: Optional[dict[str, Any]]) -> Resolution:
    if slots.service:
        svc = registry.services[slots.service]
        return resolve("service", [Candidate(svc.name, 100, "named in the question")], exact=Candidate(svc.name, 100, "named in the question"))
    if slots.service_candidates:
        cands = [Candidate(name, 60, "the question's words match this service") for name in slots.service_candidates]
        return resolve("service", cands)
    if bound and bound.get("value") and bound["value"] in registry.services:
        return resolve("service", [], bound=Candidate(bound["value"], 100, "chosen earlier in this chat"))
    return resolve("service", [], none_reason="The question does not name a service from the registry.")


# Tag ----------------------------------------------------------------------------


def _tag_key(tag: str) -> tuple:
    return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.\-]", tag))


def resolve_tag(
    slots: Slots,
    service: Optional[Service],
    list_tags: Callable[[str], list[str]],
    bound: Optional[dict[str, Any]],
) -> Resolution:
    """A production deploy runs only with a tag that is in ACR, or the job's own tag chosen explicitly."""
    repo = service.acr_repo if service else ""
    try:
        tags = list_tags(repo) if repo else []
        error = ""
    except Exception as exc:  # the registry did not answer
        tags, error = [], f"ACR did not answer ({type(exc).__name__})"
    four_part = sorted({t for t in tags if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", t)}, key=_tag_key, reverse=True)
    newest = [Candidate(t, 60 - i, "newest tags in ACR") for i, t in enumerate(four_part[:3])]
    keep = Candidate("Keep the tag already set on the job", 40, "deploys whatever the job is configured with", extra={"keep_job_tag": True})
    if slots.tag:
        if slots.tag in tags:
            return resolve("tag", [], exact=Candidate(slots.tag, 100, "named in the question and present in ACR"))
        reason = f"{slots.tag} is not in ACR for {repo or 'this service'}." if repo and not error else (error or "This service has no image repository to check the tag against.")
        res = resolve("tag", newest + [keep])
        res.outcome, res.confidence, res.rule, res.reason = "ask", min(res.confidence, 60), "tag_not_found", reason
        return res
    if slots.refers_tag and bound and bound.get("value"):
        value = bound["value"]
        if not tags or value in tags:
            return resolve("tag", [], bound=Candidate(value, 100, "the tag used earlier in this chat"))
    res = resolve("tag", newest + [keep])
    res.outcome, res.rule = "ask", "tag_not_named"
    res.confidence = min(res.confidence, 69)
    res.reason = "A production deploy needs a tag. Pick one, or keep the job's current tag." + (f" {error}." if error else "")
    return res


# Machine ------------------------------------------------------------------------


def resolve_machine(slots: Slots, machines: list[dict[str, Any]], bound: Optional[dict[str, Any]], question: str) -> Resolution:
    low = question.lower()
    qc = compact(question)
    exact = None
    candidates: list[Candidate] = []
    for m in machines:
        mid = str(m.get("id") or "")
        if not mid:
            continue
        if re.search(rf"(?<![a-z0-9-]){re.escape(mid)}(?![a-z0-9-])", low):
            exact = Candidate(mid, 100, "machine id in the question")
            break
        features: dict[str, int] = {}
        hints = [str(h).lower() for h in m.get("host_hints") or []]
        if any(len(h) > 5 and (h in low or compact(h) in qc) for h in hints):
            features["host_hint"] = 60
        role = str(m.get("role") or "")
        role_words = {"db": r"\b(db|database|mongo|postgres|redis)\b", "app": r"\b(app|application|app server|consumer)\b", "dgx": r"\bdgx\b", "windows": r"\b(windows|elastic)\b"}
        if role in role_words and re.search(role_words[role], low):
            features["role"] = 30
        env = str(m.get("env") or "")
        if (env == "prod" and slots.env in {"prod", "cp_prod"}) or (env == "test" and re.search(r"\b(test|staging|stage)\b", low)):
            features["env"] = 20
        elif env and (slots.env != "none" or re.search(r"\b(test|staging|stage)\b", low)):
            features["other_env"] = -30
        product = str(m.get("product") or "")
        asked_product = "metantz" if "metantz" in low else "sprouts"
        if product and product == asked_product:
            features["product"] = 15
        elif product:
            features["other_product"] = -30
        if any(v > 0 for k, v in features.items() if k != "product"):
            score = max(0, min(100, sum(features.values())))
            candidates.append(Candidate(mid, score, ", ".join(features), features))
    if exact is None and bound and bound.get("value") and (slots.refers_service or slots.refers_job or not candidates):
        if any(m.get("id") == bound["value"] for m in machines):
            return resolve("machine", candidates, bound=Candidate(bound["value"], 100, "used earlier in this chat"))
    return resolve("machine", candidates, exact=exact, none_reason="The question does not name a server. Name one, such as sprouts-prod-app.")


# Grafana datasource -----------------------------------------------------------


def env_label_for(service: Optional[Service], slots: Slots) -> str:
    if service and service.logs.app:
        return service.logs.app
    return ""


def resolve_datasource(
    kind: str,
    slots: Slots,
    service: Optional[Service],
    datasources: list[dict[str, Any]],
    bound: Optional[dict[str, Any]],
    list_error: str = "",
) -> Resolution:
    """logs -> a Loki datasource; metrics -> a Prometheus datasource. Environment from the service's Loki app label."""
    wanted_type = "loki" if kind == "logs" else "prometheus"
    env_label = env_label_for(service, slots)
    env_word = env_label.split("-")[-1] if env_label else ("prod" if slots.env in {"prod", "cp_prod"} else "test" if slots.env in {"staging", "dev"} else "")
    candidates: list[Candidate] = []
    filtered: list[dict[str, str]] = []
    for ds in datasources:
        name = str(ds.get("name") or "")
        if str(ds.get("type") or "").lower() != wanted_type:
            filtered.append({"name": name, "reason": f"type {ds.get('type')}, need {wanted_type}"})
            continue
        if re.search(r"amaara|amara", name, re.I):
            filtered.append({"name": name, "reason": "excluded source"})
            continue
        features = {"type": 50}
        low = name.lower()
        if env_word and env_word in low:
            features["env"] = 30
        elif env_word and re.search(r"prod|test|staging", low):
            features["other_env"] = -30
        if ds.get("isDefault"):
            features["default"] = 5
        candidates.append(Candidate(name, max(0, sum(features.values())), ", ".join(features), features, {"uid": ds.get("uid", ""), "type": wanted_type}))
    if bound and bound.get("value") and bound.get("kind") == kind and slots.refers_service:
        for c in candidates:
            if c.name == bound["value"]:
                return resolve("datasource", candidates, bound=c, filtered_out=filtered)
    reason = list_error or f"Grafana has no {wanted_type} datasource."
    return resolve("datasource", candidates, filtered_out=filtered, none_reason=reason)


# Azure resource group ---------------------------------------------------------


def resolve_group(slots: Slots, groups: list[dict[str, Any]], question: str, bound: Optional[dict[str, Any]], list_error: str = "") -> Resolution:
    low = question.lower()
    candidates: list[Candidate] = []
    exact = None
    for g in groups:
        name = str(g.get("name") or "")
        if not name:
            continue
        if re.search(rf"(?<![a-z0-9_-]){re.escape(name.lower())}(?![a-z0-9_-])", low):
            exact = Candidate(name, 100, "group named in the question")
            break
        features: dict[str, int] = {}
        resources = [str(r).lower() for r in g.get("resources") or []]
        if any(len(r) > 4 and r in low for r in resources):
            features["contains_named_resource"] = 60
        tokens = [t for t in re.split(r"[^a-z0-9]+", name.lower()) if len(t) >= 4 and t not in {"group", "resource", "resources"}]
        if any(re.search(rf"\b{re.escape(t)}\b", low) for t in tokens):
            features["name_token"] = 30
        if bound and bound.get("value") and any(str(bound["value"]).lower() == r for r in resources):
            features["holds_bound_machine"] = 20
        if features:
            candidates.append(Candidate(name, min(100, sum(features.values())), ", ".join(features), features))
    if exact is None and bound and bound.get("value") and slots.refers_service:
        for g in groups:
            if g.get("name") == bound["value"]:
                return resolve("resource_group", candidates, bound=Candidate(bound["value"], 100, "used earlier in this chat"))
    return resolve("resource_group", candidates, exact=exact, none_reason=list_error or "No Azure resource group matches the question.")


# Jenkins build number -------------------------------------------------------------


def resolve_build(question: str) -> Optional[str]:
    match = re.search(r"\bbuild\s*#?\s*(\d{1,8})\b", question, re.I)
    return match.group(1) if match else None
