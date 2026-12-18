"""Jenkins job choice: hard filters, features, then the shared confidence rules."""

from __future__ import annotations

import re
from typing import Any, Optional

from app.decide.rules import Candidate, Resolution, resolve
from app.decide.slots import Slots, compact, service_labels
from app.policy.allowlist import NEVER_TOUCH
from app.registry.schema import Service, ServiceRegistry

GENERIC = {"service", "services", "sprouts", "backend", "frontend", "app", "deploy", "prod", "staging"}
QUALIFIERS = ("deepseek", "new", "gke", "api", "cloudrun", "voice", "ml")


def never_touch(job: str) -> bool:
    parts = [p.strip().lower() for p in job.split("/")]
    for name in NEVER_TOUCH:
        low = name.lower()
        if low in parts or job.lower() == low or job.lower().startswith(low + "/"):
            return True
    return False


def env_of(job: str) -> str:
    name = job.lower()
    if re.search(r"pre-?prod", name):
        return "preprod"
    if re.search(r"patch|gold", name):
        return "patch"
    if "cp-prod" in name:
        return "cp_prod"
    if re.search(r"prod", name):
        return "prod"
    if re.search(r"staging", name):
        return "staging"
    if re.search(r"dev-deploy|dev-build|\bdev\b", name):
        return "dev"
    return "other"


def fits(job: str, env: str) -> tuple[bool, str]:
    """Hard filter. Dev never reaches CP-Staging; prod never reaches CP-Prod unless CP was said."""
    if never_touch(job):
        return False, "never_touch"
    job_env = env_of(job)
    if job_env in {"preprod", "patch"}:
        return False, f"{job_env} job is never a plain deploy"
    if env == "dev":
        ok = job_env == "dev" and "cp-staging" not in job.lower()
    elif env == "staging":
        ok = job_env in {"staging", "dev"} and not job_env == "prod"
    elif env == "prod":
        ok = job_env == "prod"
    elif env == "cp_prod":
        ok = job_env == "cp_prod"
    elif env == "preprod":
        ok = False
    else:
        ok = job_env in {"dev", "staging", "other"}
    return ok, "" if ok else f"job is {job_env}, asked {env}"


def _service_tokens(service: Service) -> list[str]:
    tokens: list[str] = []
    for label in service_labels(service):
        whole = compact(label)
        if len(whole) >= 6 and whole not in GENERIC:
            tokens.append(whole)
        for part in re.split(r"[^a-z0-9]+", label.lower()):
            if len(part) >= 5 and part not in GENERIC:
                tokens.append(part)
    return sorted(set(tokens), key=len, reverse=True)


def registry_jobs(service: Optional[Service], env: str) -> list[str]:
    if not service:
        return []
    if env in {"prod", "cp_prod"}:
        return [j for j in service.prod_deploy_jobs if env_of(j) == env]
    return [j for j in [service.staging_deploy_job] if j]


def score_job(job: str, slots: Slots, service: Optional[Service], question_compact: str) -> Candidate:
    features: dict[str, int] = {}
    name = compact(job)
    leaf = compact(job.split("/")[-1])
    reg = registry_jobs(service, slots.env if slots.env != "none" else "dev")
    if service and job in (service.prod_deploy_jobs + [service.staging_deploy_job]):
        features["registry_job"] = 40
    if service:
        tokens = _service_tokens(service)
        whole = [t for t in tokens if t in name and len(t) >= 8]
        part = [t for t in tokens if t in name]
        if whole:
            features["service_name"] = 30
        elif part:
            features["service_tokens"] = 15
    if leaf and len(leaf) >= 8 and leaf in question_compact:
        features["leaf_in_question"] = 50
    if slots.env != "none" and fits(job, slots.env)[0]:
        features["env_word"] = 20
    if len(reg) == 1 and reg[0] == job:
        features["single_registry_default"] = 10
    asked = slots.question.lower()
    leaf_words = set(re.split(r"[^a-z]+", job.split("/")[-1].lower()))
    # "deploy X to staging": the job whose own environment is staging and that deploys (not a build, not CP or dev).
    if slots.env != "none" and env_of(job) == slots.env:
        features["same_env"] = 25
    if re.search(r"\bdeploy", asked) and "build" in leaf_words and "build" not in asked:
        features["build_not_asked"] = -30
    if "cp" in leaf_words and not re.search(r"\b(cp|candidate)\b", asked):
        features["unasked_cp"] = -30
    for word in QUALIFIERS:
        if re.search(rf"(?<![a-z]){word}(?![a-z])", job.split("/")[-1].lower().replace("-", " ")) and word not in asked:
            features[f"unasked_{word}"] = -15
    score = max(0, min(100, sum(features.values())))
    why = ", ".join(k.replace("_", " ") for k, v in features.items() if v > 0) or "weak name match"
    return Candidate(job, score, why, features)


def resolve_job(
    slots: Slots,
    jobs: list[str],
    registry: ServiceRegistry,
    bound_job: Optional[dict[str, Any]] = None,
    list_error: str = "",
) -> Resolution:
    service = registry.services.get(slots.service) if slots.service else None
    env = slots.env
    # A follow-up ("deploy it again") keeps the environment of the job it refers to.
    if env == "none" and slots.refers_job and bound_job and bound_job.get("env"):
        env = bound_job["env"]
        slots.env = env
    known = set(jobs)
    filtered_out: list[dict[str, str]] = []
    candidates: list[Candidate] = []
    qc = compact(slots.question)
    for job in jobs:
        ok, why = fits(job, env)
        if not ok:
            if service and any(t in compact(job) for t in _service_tokens(service)):
                filtered_out.append({"name": job, "reason": why})
            continue
        candidate = score_job(job, slots, service, qc)
        if candidate.score > 0 and (not service or "registry_job" in candidate.features or "service_name" in candidate.features or "service_tokens" in candidate.features or "leaf_in_question" in candidate.features):
            candidates.append(candidate)

    exact = None
    if slots.job_mention and slots.job_mention in known and fits(slots.job_mention, env if env != "none" else env_of(slots.job_mention))[0]:
        exact = Candidate(slots.job_mention, 100, "named in the question", {"exact": 100})
    else:
        leaf_hits = [c for c in candidates if c.features.get("leaf_in_question")]
        if len(leaf_hits) == 1:
            exact = Candidate(leaf_hits[0].name, 100, "job name in the question", {"exact": 100})

    bound = None
    if exact is None and slots.refers_job and bound_job and bound_job.get("value"):
        value = bound_job["value"]
        still_there = (value in known) if jobs else True
        if still_there and fits(value, env if env != "none" else env_of(value))[0]:
            bound = Candidate(value, 100, "chosen earlier in this chat", {"bound": 100})

    reason = list_error or ("No Jenkins job fits that service and environment." if service else "Name the service to deploy.")
    resolution = resolve("jenkins_job", candidates, exact=exact, bound=bound, filtered_out=filtered_out, none_reason=reason)

    # Services with several registry jobs for one environment offer all of them as one option, never by default.
    reg = registry_jobs(service, env)
    if resolution.outcome == "ask" and len(reg) > 1 and all(j in known or not jobs for j in reg):
        resolution.candidates.insert(
            0,
            Candidate(
                f"All {len(reg)} registry {env} jobs for {service.name}",
                resolution.candidates[0].score if resolution.candidates else 0,
                "every job in services.yaml for this environment",
                {},
                {"jobs": reg},
            ),
        )
    return resolution
