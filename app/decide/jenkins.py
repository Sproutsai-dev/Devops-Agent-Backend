"""Jenkins job choice: hard filters, features, then the shared confidence rules."""

from __future__ import annotations

import re
from typing import Any, Optional

from app.decide.names import match_names, owner_of
from app.decide.rules import Candidate, Resolution, resolve
from app.decide.slots import Slots, asks_candidate_platform, asks_software_stack, compact, named_in, service_labels
from app.policy.allowlist import NEVER_TOUCH
from app.registry.schema import Service, ServiceRegistry

GENERIC = {"service", "services", "sprouts", "backend", "frontend", "app", "deploy", "prod", "staging"}
SOFTWARE_STACK = "software-stack-pipelines"
CANDIDATE_PLATFORM = "candidate-platform"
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


def in_candidate_platform(job: str) -> bool:
    return job.split("/")[0].lower() == CANDIDATE_PLATFORM or "cp" in re.split(r"[^a-z0-9]+", job.split("/")[-1].lower())


def in_software_stack(job: str) -> bool:
    """A pipeline of the software-stack view. Its staging pipelines are named Service-Dev-Deploy, also when Jenkins
    lists one without its view."""
    if "/" in job:
        return job.split("/")[0].lower() == SOFTWARE_STACK
    return "dev-deploy" in job.lower() and not in_candidate_platform(job)


def _name_strength(candidate: Candidate) -> int:
    """How surely the job belongs to the service: 3 the registry says so, 2 its full name, 1 a part of it."""
    f = candidate.features
    return 3 if "registry_job" in f else 2 if "service_name" in f or "leaf_in_question" in f else 1


def _in_namespace(candidates: list[Candidate], question: str) -> tuple[list[Candidate], list[dict[str, str]]]:
    """A dev or staging deploy runs in software-stack. Another namespace is used only when the question names it."""
    if asks_candidate_platform(question) and not asks_software_stack(question):
        kept = [c for c in candidates if not in_software_stack(c.name)]
        why = "it is a software-stack pipeline, and the question names candidate platform"
    else:
        stack = [c for c in candidates if in_software_stack(c.name)]
        strongest = max((_name_strength(c) for c in stack), default=0)
        kept = [c for c in candidates if in_software_stack(c.name) or _name_strength(c) > strongest]
        why = "it is not a software-stack pipeline; name its namespace, for example candidate platform, to use it"
    names = {c.name for c in kept}
    return kept, [{"name": c.name, "reason": why} for c in candidates if c.name not in names]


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


_ENV_NAMES = {"cp_prod": "candidate platform production", "prod": "production", "patch": "patch release", "other": "general"}
_BUILD_ONLY = re.compile(r"\bbuild\s+(?:pipeline|job)\b|\bbuild\b(?!\s*(?:and|&)\s*deploy)", re.I)


def _is_build(job: str) -> bool:
    return bool(re.search(r"build", job.split("/")[-1], re.I)) and not re.search(r"deploy", job.split("/")[-1], re.I)


def by_name(slots: Slots, jobs: list[str], registry: ServiceRegistry, env: str) -> Optional[Resolution]:
    """The pipeline whose name carries every word the order names. None when the order names nothing by itself
    ("deploy it again"). A word that is left over means another service, so it is asked and never dropped."""
    question = slots.question
    pool = [j for j in jobs if fits(j, env)[0]]
    wants_cp = asks_candidate_platform(question) and not asks_software_stack(question)
    lower = env in {"dev", "staging", "none"}
    left_out: list[dict[str, str]] = []
    if lower and wants_cp:
        pool = [j for j in pool if not in_software_stack(j)]
    named = match_names(question, pool, registry, jobs)
    if named is None:
        return None
    best = named.best
    if not (_BUILD_ONLY.search(question) and not re.search(r"\bdeploy", question, re.I)) and any(not _is_build(m.job) for m in best):
        best = [m for m in best if not _is_build(m.job)]
    unasked_namespace = False
    if lower:
        view = [m for m in best if in_candidate_platform(m.job)] if wants_cp else [m for m in best if in_software_stack(m.job)]
        listed = [m for m in best if (owner := owner_of(m.job, registry)) and owner.staging_deploy_job == m.job]
        kept = view or ([] if wants_cp else listed) or best
        why = "the question names candidate platform" if wants_cp else "it is not a software-stack pipeline; name its namespace, for example candidate platform, to use it"
        left_out = [{"name": m.job, "reason": why} for m in best if m not in kept]
        best = kept
        unasked_namespace = not wants_cp and not view and not listed and any(in_candidate_platform(m.job) for m in best)

    where = "dev or staging" if env == "none" else _ENV_NAMES.get(env, env)
    elsewhere = match_names(question, [j for j in jobs if not never_touch(j) and env_of(j) != "patch"], registry, jobs) or named
    if not best or (named.left_over and not any(m.complete for m in best) and not elsewhere.left_over and any(m.complete for m in elsewhere.best)):
        # The whole name exists, only not for this environment. A pipeline that shares one word with it is not offered.
        other = [m.job for m in elsewhere.best if m.complete]
        filtered = [{"name": j, "reason": "it is in another namespace" if fits(j, env)[0] else f"it is a {_ENV_NAMES.get(env_of(j), env_of(j))} pipeline"} for j in other[:6]]
        return resolve("jenkins_job", [], filtered_out=filtered, none_reason=f"No {where} pipeline in Jenkins is named {named.phrase!r}.")
    owners = {m.job: (svc.name if (svc := owner_of(m.job, registry)) else "") for m in best}
    candidates = [
        Candidate(m.job, 90 if m.complete and not named.left_over else 45, f"its name carries {m.label!r}" if m.complete else "a part of its name fits", {"by_name": 90}, {"services": {m.job: owners[m.job]}})
        for m in best
    ]
    res = resolve("jenkins_job", candidates, filtered_out=left_out)
    complete = all(m.complete for m in best)
    if named.left_over:
        reason = f"No {where} pipeline is named {named.phrase!r}. " + ("The closest one is below." if len(best) == 1 else "These are the closest ones.")
        rule = "name_left_over"
    elif named.typo:
        reason, rule = f"I read {named.phrase!r} as a close name. Is this the one?", "close_name"
    elif unasked_namespace:
        reason, rule = "The software-stack view has no pipeline for this. The closest one is in candidate platform.", "other_namespace"
    elif len(best) > 1:
        reason, rule = f"{len(best)} pipelines fit {named.phrase!r}.", "tie"
    elif not complete:
        reason, rule = f"Only a part of this pipeline's name is in {named.phrase!r}.", "weak_match"
    else:
        return res
    res.outcome, res.chosen, res.rule, res.reason, res.confidence = "ask", None, rule, reason, 69
    return res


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

    if env in {"dev", "staging", "none"}:
        candidates, elsewhere = _in_namespace(candidates, slots.question)
        filtered_out += elsewhere

    exact = None
    if slots.job_mention and slots.job_mention in known and fits(slots.job_mention, env if env != "none" else env_of(slots.job_mention))[0]:
        exact = Candidate(slots.job_mention, 100, "named in the question", {"exact": 100})
    else:
        leaf_hits = [c for c in candidates if c.features.get("leaf_in_question")]
        if leaf_hits:
            # The longest name wins when the others are only a part of it.
            longest = max(leaf_hits, key=lambda c: len(compact(c.name.split("/")[-1])))
            whole = compact(longest.name.split("/")[-1])
            if all(c is longest or (compact(c.name.split("/")[-1]) in whole and compact(c.name.split("/")[-1]) != whole) for c in leaf_hits):
                exact = Candidate(longest.name, 100, "job name in the question", {"exact": 100})

    bound = None
    if exact is None and slots.refers_job and bound_job and bound_job.get("value"):
        value = bound_job["value"]
        still_there = (value in known) if jobs else True
        if still_there and fits(value, env if env != "none" else env_of(value))[0]:
            bound = Candidate(value, 100, "chosen earlier in this chat", {"bound": 100})

    if exact is None and bound is None and jobs:
        spoken = by_name(slots, jobs, registry, env)
        # What the words name decides. A service that came from the chat ("deploy it") has no words of its own here.
        if spoken is not None and (spoken.outcome != "none" or not candidates or service is None or named_in(slots.question, service)):
            return _with_all_registry_jobs(spoken, service, env, known, bool(jobs))

    reason = list_error or ("No Jenkins job fits that service and environment." if service else "Name the service to deploy.")
    resolution = resolve("jenkins_job", candidates, exact=exact, bound=bound, filtered_out=filtered_out, none_reason=reason)

    unnamed = resolution.chosen
    if (
        resolution.outcome == "pick" and exact is None and bound is None and unnamed is not None
        and env in {"dev", "staging", "none"} and in_candidate_platform(unnamed.name)
        and "registry_job" not in unnamed.features and not asks_candidate_platform(slots.question)
    ):
        # Only candidate platform has a pipeline for this service, and nobody asked for candidate platform.
        resolution.outcome, resolution.chosen, resolution.rule, resolution.confidence = "ask", None, "other_namespace", 69
        resolution.reason = "The software-stack view has no pipeline for this. The closest one is in candidate platform."

    return _with_all_registry_jobs(resolution, service, env, known, bool(jobs))


def _with_all_registry_jobs(resolution: Resolution, service: Optional[Service], env: str, known: set[str], listed: bool) -> Resolution:
    """Services with several registry jobs for one environment offer all of them as one option, never by default."""
    reg = registry_jobs(service, env)
    if resolution.outcome == "ask" and len(reg) > 1 and all(j in known or not listed for j in reg) and {c.name for c in resolution.candidates} & set(reg):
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
