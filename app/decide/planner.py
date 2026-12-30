"""Turn scored slots into steps, a choice, a reply, or a delegated plan, for every intent.

A step is produced only when every target it touches was resolved at confidence 100. The first
target that is not certain becomes a choice card; a target that has no candidates becomes a reply
that says why. Nothing here runs a step.
"""

from __future__ import annotations

import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Optional

from app.decide.context import binding_is_fresh
from app.decide.intents import LABELS, READ_INTENTS, WRITE_INTENTS
from app.decide.jenkins import env_of, fits, in_software_stack, never_touch, resolve_job
from app.decide.names import name_words, own_words, owner_of
from app.decide.orders import deploy_order, names_everything, waits_for
from app.decide.period import DEFAULT_DAYS, is_month_to_date, period_args, read_period
from app.decide.pipelines import Target, named_services, named_targets
from app.decide.providers import Providers
from app.decide.rules import Candidate, Resolution, resolve
from app.decide.slots import Slots, compact, service_labels
from app.decide.targets import resolve_build, resolve_datasource, resolve_group, resolve_machine, resolve_service, resolve_tag
from app.registry.schema import LokiLabels, Service, ServiceRegistry

# Tools each intent may use. A delegated plan is checked against this list before it runs.
TOOLS_BY_INTENT: dict[str, frozenset[str]] = {
    "deploy": frozenset({"jenkins.set_tag", "jenkins.build", "jenkins.stop_build", "obs.verify_release"}),
    # acr.promote_gold: a single-service full release tags the chosen image digest GOLD and pushes it before the prod deploy.
    # vm.run_script: a full production release runs release_branch.sh and azure-release.sh on the release server.
    "release": frozenset({"acr.promote_gold", "vm.run_script", "jenkins.set_tag", "jenkins.build", "obs.verify_release", "release.branch", "plan.hold"}),
    "logs": frozenset({"logs.search"}),
    "metrics": frozenset({"prom.query", "grafana.query", "obs.service_health"}),
    "health": frozenset({"obs.service_health", "prom.query"}),
    "azure": frozenset({"azure.health"}),
    "cost": frozenset({"cost.query"}),
    "cost_review": frozenset({"azure.cost_review"}),
    "security": frozenset({"security.audit"}),
    "jenkins_read": frozenset({"jenkins.query"}),
    "ssh": frozenset({"vm.ssh", "vm.status", "vm.inspect"}),
    "containers": frozenset({"vm.containers", "vm.status"}),
    "edge": frozenset({"edge.instruct"}),
    "operate": frozenset(
        {"vm.ssh", "vm.status", "vm.inspect", "vm.containers", "azure.health", "jenkins.query", "logs.search", "obs.service_health", "prom.query"}
    ),
    "remediate": frozenset(),  # the fix graph chooses its own steps, each authorized separately
    "reply": frozenset(),
    "other": frozenset(
        {"release.branch", "obs.service_health", "prom.query", "grafana.query", "azure.health", "cost.query", "jenkins.query", "acr.name",
         "github.reach", "github.commits", "approvals.list", "catalog.staging", "prometheus.ready", "grafana.metrics_status", "grafana.logs_status"}
    ),
}

WRITE_TOOLS = frozenset(
    {"acr.promote_gold", "vm.run_script", "jenkins.set_tag", "jenkins.build", "vm.containers", "vm.clone", "vm.replay", "obs.verify_release",
     "vm.write_file", "vm.edit_file", "vm.cron", "nginx.site", "vm.certbot", "aws.route53_record", "jenkins.create_job", "jenkins.delete_job", "jenkins.stop_build"}
)
# Tools whose tier depends on the call: aws.call is a read for list/describe/get and a change otherwise.
CALL_TIER_TOOLS = frozenset({"aws.call", "az.call"})
PROD_ENVS = frozenset({"prod", "cp_prod", "preprod", "patch"})


def tier_of(tool: str, args: Optional[dict[str, Any]] = None, job: str = "") -> str:
    args = args or {}
    if tool == "aws.call":
        from app.connectors.aws import tier as aws_tier

        return aws_tier(str(args.get("service") or ""), str(args.get("operation") or ""), _json_args(args.get("params")))[0]
    if tool == "az.call":
        from app.decide.ops import az_tier

        return az_tier(str(args.get("command") or ""))[0]
    if tool == "jenkins.delete_job":
        return "T2"
    if tool not in WRITE_TOOLS:
        return "T0"
    if tool == "vm.containers" and str(args.get("action") or "") in {"rm", "remove", "delete", "prune"}:
        return "T2"
    if tool in {"aws.route53_record", "vm.cron", "nginx.site"} and str(args.get("action") or "").lower() in {"delete", "remove"}:
        return "T2"
    return "T1"


def _json_args(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    try:
        got = json.loads(value or "{}")
    except (TypeError, ValueError):
        return {}
    return got if isinstance(got, dict) else {}


def plan_hash(steps: list[dict[str, Any]]) -> str:
    body = [{"tool": s.get("tool"), "job": s.get("job", ""), "args": s.get("args") or {}} for s in steps]
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


@dataclass
class Outcome:
    kind: str  # plan | choice | reply | delegate | refused | remediate
    intent: str
    steps: list[dict[str, Any]] = field(default_factory=list)
    resolutions: list[Resolution] = field(default_factory=list)
    choice: Optional[dict[str, Any]] = None
    # When something was not found or the ask is too vague: the question put back to the person, with quick answers.
    ask: Optional[dict[str, Any]] = None
    reply: str = ""
    constraints: dict[str, Any] = field(default_factory=dict)
    workflow: str = ""
    bindings: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def confidence(self) -> int:
        values = [r.confidence for r in self.resolutions]
        return min(values) if values else 100

    def to_dict(self) -> dict[str, Any]:
        from app.decide.ops import enrich_steps, plan_confidence

        # Each change carries its undo and reversibility before the hash is taken, so the admin approves them with it.
        self.steps = enrich_steps(self.steps) if self.steps else self.steps
        return {
            "kind": self.kind,
            "intent": self.intent,
            "steps": self.steps,
            "plan_hash": plan_hash(self.steps) if self.steps else "",
            "resolutions": [r.to_dict() for r in self.resolutions],
            "confidence": plan_confidence(self.steps, self.confidence) if self.kind != "choice" else min(self.confidence, 99),
            "choice": self.choice,
            "reply": self.reply,
            "constraints": self.constraints,
            "workflow": self.workflow,
            "ask": self.ask,
        }


# Choices where the person may pick several options and submit them together. Every other target is one per plan.
SEVERAL_BY_INTENT: dict[str, tuple[str, ...]] = {"deploy": ("jenkins_job", "service"), "containers": ("container",)}
MAX_DEPLOY_OPTIONS = 8
MAX_LISTED_PIPELINES = 60
_OTHER_PLACE = re.compile(r"\b(?:to|on|in|into|for)\s+(?:the\s+)?(demo|uat|qa|sandbox|beta|canary|sit|perf|load ?test)\b(?:\s+(?:env\w*|server|cluster))?|\b(uat|qa|demo)$", re.I)
_LOOSE_TAG = re.compile(r"\b(?:with |using |at )?(?:the )?(?:image )?(?:tag|version)\s*[:=]?\s*(v?\d[\w.-]*)", re.I)
_BRANCH = re.compile(r"\bbranch\s*[:=]?\s+(?!(?:to|on|in|for|and|with|please|now|staging|dev|prod|is|of)\b)([\w][\w./-]*)|\b(?:from|on|of|using|with)\s+(?:the\s+)?([\w][\w./-]*)\s+branch\b", re.I)
_NOT_ON_A_SERVER = re.compile(r"\b(?:azure|aws|route ?53|dns|jenkins|pipeline|resource group|storage account|s3|key ?vault)\b|\b(?:create|new|provision|launch)\b[^.]{0,30}\b(?:vm|server|machine|instance)\b", re.I)
_EVERYTHING_WORDS = re.compile(r"\beverything\b", re.I)


class _Stop(Exception):
    def __init__(self, outcome: Outcome) -> None:
        self.outcome = outcome


QUESTIONS = {
    "intent": "What should I do?",
    "service": "Which service do you mean?",
    "jenkins_job": "Which Jenkins job should run?",
    "tag": "Which image tag should be deployed?",
    "machine": "Which server do you mean?",
    "datasource": "Which Grafana datasource should I read?",
    "resource_group": "Which Azure resource group?",
}


class Planner:
    """One question's plan. `pinned` holds the person's answers to earlier choice cards, by kind."""

    def __init__(
        self,
        slots: Slots,
        registry: ServiceRegistry,
        providers: Providers,
        context: dict[str, Any],
        pinned: Optional[dict[str, dict[str, Any]]] = None,
        memory: Any = None,
        model: Any = None,
    ) -> None:
        self.model = model  # reads the similar pipelines of a deploy with their scripts, or None
        self.memory = memory  # a DocStore holding earlier choice-card answers, or None
        self.slots = slots
        self.registry = registry
        self.providers = providers
        self.context = context
        self.pinned = pinned or {}
        self.resolutions: list[Resolution] = []
        self.bindings: dict[str, dict[str, Any]] = {}

    # Helpers ---------------------------------------------------------------

    def _bound(self, key: str) -> Optional[dict[str, Any]]:
        if not binding_is_fresh(self.context, key):
            return None
        return (self.context.get("bindings") or {}).get(key)

    def _pinned(self, kind: str, several: bool = False) -> Optional[Resolution]:
        pin = self.pinned.get(kind)
        if not pin:
            return None
        if len((pin.get("extra") or {}).get("picked") or []) > 1 and not several:
            return None  # several were picked, and this question works on one target only: ask again
        chosen = Candidate(pin["name"], 100, "chosen by you", {"chosen": 100}, pin.get("extra") or {})
        return Resolution(kind, "pick", 100, "chosen_by_user", chosen, [chosen])

    def _settle(self, res: Resolution, intent: str, label: str = "", pin: str = "") -> Candidate:
        """Record a resolution. Not certain -> choice card; nothing matched -> reply. Both stop the plan.
        `pin` names the answer when one plan asks the same kind of question for several services."""
        several = res.kind in SEVERAL_BY_INTENT.get(intent, ())
        pinned = self._pinned(pin or res.kind, several)
        if pinned is not None:
            res = pinned
        else:
            from app.decide.memory import apply as remember

            res = remember(self.memory, res, self.slots.question)
        self.resolutions.append(res)
        if res.certain:
            return res.chosen  # type: ignore[return-value]
        if res.outcome == "ask" and res.candidates:
            raise _Stop(
                Outcome(
                    "choice",
                    intent,
                    resolutions=list(self.resolutions),
                    choice={
                        "kind": res.kind,
                        "question": label or QUESTIONS.get(res.kind, f"Which {res.kind}?"),
                        "reason": res.reason or _rule_text(res),
                        "options": res.options(4 if res.kind in {"jenkins_job", "tag", "intent"} else 3),
                        **({"multi": True} if several else {}),
                        **({"pin": pin} if pin else {}),
                    },
                )
            )
        why = res.reason or f"Nothing matched for {res.kind}."
        excluded = "".join(f"\n- {row['name']}: {row['reason']}" for row in res.filtered_out[:6])
        raise _Stop(Outcome("reply", intent, resolutions=list(self.resolutions), reply=why + (f"\nLeft out:{excluded}" if excluded else "")))

    def _bind(self, key: str, value: str, source: str, **extra: Any) -> None:
        self.bindings[key] = {"value": value, "source": source, **extra}

    def _live(self) -> tuple[list[dict[str, Any]], str]:
        try:
            listing = self.providers.services()
        except Exception as exc:  # a provider without the list (older fakes) reads as empty
            return [], type(exc).__name__
        return list(listing.items or []), listing.error

    def _service(self, intent: str, required: bool = True) -> Optional[Service]:
        named = self.slots.service or self.slots.service_candidates or self.slots.live_service
        bound = self._bound("service") if (self.slots.refers_service or not named) else None
        live, live_error = self._live()
        machines = list(self.providers.fleet().items or []) if not named else []
        res = resolve_service(self.slots, self.registry, bound, live, machines, live_error)
        if res.outcome == "none" and not required and "service" not in self.pinned:
            return None
        chosen = self._settle(res, intent)
        self.slots.service = chosen.name if chosen.name in self.registry.services else ""
        row = next((r for r in live if r.get("name") == chosen.name), None)
        hosts = list(chosen.extra.get("hosts") or (row or {}).get("hosts") or [])
        self._bind("service", chosen.name, self.resolutions[-1].rule, **({"hosts": hosts} if hosts else {}))
        found = self.registry.services.get(chosen.name)
        if found is not None:
            return found
        # A running service that services.yaml does not list: its container name is its only label.
        logs = bool(chosen.extra.get("logs") if "logs" in chosen.extra else (row or {}).get("logs"))
        self.slots.live_service = chosen.name
        self.slots.live_hosts = hosts
        self.slots.live_logs = logs
        return Service(name=chosen.name, containers=[chosen.name], logs=LokiLabels(container=chosen.name if logs else ""), full_release=False)

    def _hosts_for(self, service: Service) -> list[str]:
        """The hosts to read: the one the question names, else every host the service runs on."""
        if service.name in self.registry.services or not self.slots.live_hosts:
            return []
        low = self.slots.question.lower()
        named = [h for h in self.slots.live_hosts if h.lower() in low]
        if not named:
            for m in self.providers.fleet().items or []:
                labels = [str(m.get("id") or ""), *[str(x) for x in m.get("host_hints") or []]]
                if any(len(label) >= 4 and label.lower() in low for label in labels):
                    named += [h for h in self.slots.live_hosts if h.lower() in {label.lower() for label in labels}]
        return named or list(self.slots.live_hosts)

    # Intents ---------------------------------------------------------------

    def plan(self) -> Outcome:
        try:
            return self._plan()
        except _Stop as stop:
            stop.outcome.bindings = {}
            return stop.outcome

    def _plan(self) -> Outcome:
        slots = self.slots
        intent = slots.intent
        pinned_intent = self.pinned.get("intent")
        if pinned_intent:
            intent = pinned_intent["name"]
            slots.intent, slots.intents, slots.intent_confidence, slots.intent_rule = intent, [intent], 100, "chosen_by_user"
        intent_res = _intent_resolution(slots)
        if not intent_res.certain:
            self._settle(intent_res, intent, "What should I do?")
        self.resolutions.append(intent_res)

        intents = slots.intents if slots.intent_rule == "compound_read" else [intent]
        steps: list[dict[str, Any]] = []
        delegate: Optional[Outcome] = None
        for item in intents:
            built = getattr(self, f"_{item}", None)
            if built is None:
                built = self._other
            result = built(item)
            if isinstance(result, Outcome):
                if result.kind in {"delegate", "remediate", "refused", "reply"} and len(intents) == 1:
                    result.resolutions = list(self.resolutions)
                    result.bindings = dict(self.bindings)
                    return result
                delegate = delegate or result
                continue
            steps.extend(result)
        if not steps and delegate is not None:
            delegate.resolutions = list(self.resolutions)
            delegate.bindings = dict(self.bindings)
            return delegate
        for index, step in enumerate(steps, start=1):
            step["id"] = index
            step.setdefault("confidence", 100)
        return Outcome("plan", intents[0], steps=steps, resolutions=list(self.resolutions), bindings=dict(self.bindings))

    def _deploy(self, intent: str) -> list[dict[str, Any]] | Outcome:
        slots = self.slots
        listing = self.providers.jobs()
        jobs = listing.items
        if listing.error and not jobs:
            return Outcome("reply", intent, reply=f"Jenkins jobs could not be listed, so nothing was planned. {listing.error}")
        pinned_job = self.pinned.get("jenkins_job")
        order = deploy_order(slots.question, names_target=True)
        if order != "stop" and not pinned_job:
            self._check_order(intent, jobs)
        if order == "stop" and not pinned_job and not name_words(slots.question):
            slots.refers_job = True  # "stop the build" is about the pipeline this chat worked on
            if not self._bound("job"):
                ask = {"question": "Which pipeline's build should I stop? Name the service and the environment.", "suggestions": []}
                return Outcome("reply", intent, reply="No build was started in this chat, so nothing was stopped.", ask=ask)
        named = named_targets(slots, self.registry, jobs)
        picked_services = ((self.pinned.get("service") or {}).get("extra") or {}).get("picked") or []
        if len(picked_services) > 1:
            named = [Target(name, replace(slots, service=name if name in self.registry.services else "", service_candidates=[])) for name in picked_services]
        if len(named) == 1:
            # "sprouts backend, not sprouts frontend": one target is left, read from its own part of the sentence.
            slots = self.slots = named[0].slots
        if len(named) > 1 and not pinned_job:
            found = self._settle_targets(named, jobs, intent, read_scripts=order != "stop")
            return self._stop_steps(found) if order == "stop" else self._deploy_steps(intent, found, named)
        bound_job = self._bound("job")
        if bound_job and not pinned_job and not slots.job_mention and (slots.refers_job or slots.refers_service) and not name_words(slots.question):
            carried = self._same_service_elsewhere(bound_job)
            if len(carried) > 1:
                return self._deploy_steps(intent, self._settle_targets(carried, jobs, intent), carried)
            if carried:
                slots = self.slots = carried[0].slots
        res = resolve_job(replace(slots), jobs, self.registry, bound_job, listing.error)
        read = res if pinned_job or order == "stop" else self._claude_reads(slots, jobs, res)
        service: Optional[Service] = None
        # A pipeline the words name needs no service first: services.yaml does not list all of them.
        if not (slots.job_mention or pinned_job or read.candidates or read.certain or (slots.refers_job and bound_job)) and not (
            slots.service in self.registry.services or name_words(slots.question)
        ):
            service = self._service(intent)
        elif slots.service:
            service = self.registry.services.get(slots.service)
        # Claude's answer about the scripts stands. Without one, the service that is settled now can say more than the words.
        res = resolve_job(slots, jobs, self.registry, bound_job, listing.error) if read is res else read
        chosen = self._settle(res, intent)
        targets = list(chosen.extra.get("jobs") or [chosen.name])
        if self.resolutions[-1].rule == "bound" and bound_job and bound_job.get("jobs"):
            targets = list(bound_job["jobs"])
        owners = {job: _owner(self.registry, job, service, chosen.extra) for job in targets}
        if order == "stop":
            return self._stop_steps([(job, owners.get(job, "")) for job in targets], jobs)
        return self._deploy_steps(intent, [(job, owners.get(job, "")) for job in targets], named)

    def _check_order(self, intent: str, jobs: list[str]) -> None:
        """What an order says beside its target. A deploy starts as soon as it is planned, so a part that cannot be
        followed is asked about first, never dropped."""
        text = self.slots.question

        def ask(reply: str, question: str, suggestions: list[str]) -> None:
            raise _Stop(Outcome("reply", intent, resolutions=list(self.resolutions), reply=reply, ask={"question": question, "suggestions": suggestions}))

        later, order = waits_for(text)
        if later:
            ask(
                f"I can only start a deploy now. I cannot hold it for \"{later}\", so nothing was started.",
                "Should it start now, or will you ask again when it is time?",
                [order] if order else [],
            )
        known = {w for job in jobs for w in re.findall(r"[a-z0-9]+", job.lower())}
        place = _OTHER_PLACE.search(text)
        if place and self.slots.env == "none" and (place.group(1) or place.group(2)).lower() not in known:
            word = place.group(1) or place.group(2)
            start = _tidy_space(text[: place.start()] + text[place.end() :])
            ask(f"Jenkins has no {word} pipelines, so nothing was started.", "Which environment do you mean?", [f"{start} to staging", f"{start} to prod"])
        tag = _LOOSE_TAG.search(text)
        if tag and not self.slots.tag:
            start = _tidy_space(text[: tag.start()] + text[tag.end() :])
            ask(
                f"{tag.group(1)!r} is not an image tag like 0.01.29.01, so nothing was started.",
                "Which tag should be deployed?",
                [start],
            )
        if names_everything(text) and not name_words(_EVERYTHING_WORDS.sub(" ", text)):
            if self.slots.env in {"prod", "cp_prod", "preprod"}:
                ask(
                    "Every service goes to production together only through the full production release. Nothing was started.",
                    "Should I start the full production release, or deploy single services?",
                    ["Perform a full production release"],
                )
            self._pick_pipelines(intent, jobs, "These are the staging pipelines of the software-stack view. Tick the ones to run.")
        vague = re.search(r"\bthe\s+(?:new|old|other|second|first|right|correct|previous)\s+one\b", text, re.I)
        if vague and not name_words(text) and not self.slots.job_mention:
            ask("", f"Which pipeline do you mean by \"{vague.group(0)}\"? Name the service and the environment.", [])
        if not name_words(text) and not (self.slots.service or self.slots.job_mention or self.slots.refers_job or self.slots.live_service or self._bound("service")):
            if self.slots.env in {"prod", "cp_prod", "preprod"}:
                rows = [Candidate(j, 50, "a production pipeline") for j in jobs if env_of(j) == self.slots.env and not never_touch(j)]
                self._pick_pipelines(intent, jobs, "The order names no service.", rows)
            self._pick_pipelines(intent, jobs, "The order names no service. These are the staging pipelines of the software-stack view.")

    def _same_service_elsewhere(self, bound_job: dict[str, Any]) -> list[Target]:
        """ "deploy it to prod" after a staging deploy: the same services, in the environment the order names."""
        env = self.slots.env
        earlier = [str(j) for j in bound_job.get("jobs") or [bound_job.get("value")] if j]
        if env == "none" or not earlier or all(fits(job, env)[0] for job in earlier):
            return []
        found: list[Target] = []
        for job in earlier:
            words = " ".join(own_words(job))
            owner = owner_of(job, self.registry)
            question = f"{self.slots.question} ({words})"
            found.append(Target(words, replace(self.slots, question=question, service=owner.name if owner else "", refers_job=False, refers_service=False)))
        return found

    def _pick_pipelines(self, intent: str, jobs: list[str], reason: str, rows: Optional[list[Candidate]] = None) -> None:
        rows = rows if rows is not None else [Candidate(j, 50, "a staging pipeline") for j in jobs if in_software_stack(j) and env_of(j) in {"dev", "staging"} and not never_touch(j)]
        if not rows:
            return
        for row in rows:
            owner = owner_of(row.name, self.registry)
            row.extra = {"services": {row.name: owner.name if owner else ""}}
        asked = Resolution("jenkins_job", "ask", 60, "no_target_named", None, sorted(rows, key=lambda c: c.name), reason=reason)
        choice = {"kind": "jenkins_job", "question": "Which Jenkins jobs should run?", "reason": reason, "options": asked.options(MAX_LISTED_PIPELINES), "multi": True}
        raise _Stop(Outcome("choice", intent, resolutions=[*self.resolutions, asked], choice=choice))

    def _stop_steps(self, targets: list[tuple[str, str]], jobs: Optional[list[str]] = None) -> list[dict[str, Any]] | Outcome:
        """Stop the running build of each pipeline. Nothing is built and nothing on a server changes. When the order
        names no environment, the console looks at the staging and production pipelines and stops the one that runs."""
        for job, _ in targets:
            if never_touch(job):
                return Outcome("refused", "deploy", reply=f"{job} is on the never-touch list. The agent does not stop it.")
        self._bind("job", targets[0][0], self.resolutions[-1].rule, env=env_of(targets[0][0]), jobs=[job for job, _ in targets])
        also: dict[str, list[str]] = {}
        if len(targets) == 1 and jobs and self.slots.env == "none" and not self.slots.job_mention:
            live = resolve_job(replace(self.slots, env="prod"), jobs, self.registry)
            also[targets[0][0]] = [c.name for c in live.candidates if c.score >= 50 and c.name in jobs and not never_touch(c.name)]
        return [{"tool": "jenkins.stop_build", "tier": "T1", "job": job, "args": {"job": job, "service": owner, "running": "yes", **({"also": "||".join(also[job])} if also.get(job) else {})}} for job, owner in dict(targets).items()]

    def _claude_reads(self, slots: Slots, jobs: list[str], ruled: Resolution, several: bool = True) -> Resolution:
        from app.decide.pipeline_pick import choose

        return choose(self.model, self.memory, slots, jobs, self.registry, self.providers, ruled, self.slots.question, several)

    def _settle_targets(self, named: list[Target], jobs: list[str], intent: str, read_scripts: bool = True) -> list[tuple[str, str]]:
        """One pipeline for each target the order names. When any of them is unsure, one card lists them all, with
        the sure ones already ticked."""
        from app.decide.memory import apply as remember

        ruled = [resolve_job(t.slots, jobs, self.registry) for t in named]
        if read_scripts and self.model is not None:
            # One question for each target, at the same time. The progress lines need this call's context.
            with ThreadPoolExecutor(max_workers=min(4, len(named))) as pool:
                asked = [pool.submit(copy_context().run, self._claude_reads, t.slots, jobs, res, False) for t, res in zip(named, ruled)]
                ruled = [future.result() for future in asked]
        found = [(t, remember(self.memory, res, t.slots.question)) for t, res in zip(named, ruled)]
        if all(res.certain for _, res in found):
            self.resolutions += [res for _, res in found]
            return [(res.chosen.name, _owner(self.registry, res.chosen.name, self.registry.services.get(t.slots.service), res.chosen.extra)) for t, res in found]  # type: ignore[union-attr]
        options: dict[str, Candidate] = {}
        ticked: set[str] = set()
        room = max(1, MAX_DEPLOY_OPTIONS // len(found))
        for t, res in found:
            for cand in [res.chosen] if res.certain else res.candidates[:room]:
                if cand is None or cand.name in options:
                    continue
                service = self.registry.services.get(t.slots.service)
                owners = {job: _owner(self.registry, job, service, cand.extra) for job in cand.extra.get("jobs") or [cand.name]}
                options[cand.name] = replace(cand, why=f"{t.label}: {cand.why}", extra={**cand.extra, "services": owners})
                if res.certain:
                    ticked.add(cand.name)
        missing = [t.label for t, res in found if res.outcome == "none"]
        unsure = [t.label for t, res in found if res.outcome == "ask"]
        reason = " ".join(
            part
            for part in (
                f"No Jenkins pipeline fits {_and(missing)}." if missing else "",
                f"More than one pipeline could be meant for {_and(unsure)}." if unsure else "",
            )
            if part
        )
        if not options:
            left_out = "".join(f"\n- {row['name']}: {row['reason']}" for _, res in found for row in res.filtered_out[:3])
            raise _Stop(Outcome("reply", intent, resolutions=[*self.resolutions, *[r for _, r in found]], reply=reason + (f"\nLeft out:{left_out}" if left_out else "")))
        asked = Resolution("jenkins_job", "ask", 69, "several_targets", None, list(options.values()), reason=reason)
        rows = [{**row, **({"checked": True} if row["name"] in ticked else {})} for row in asked.options(MAX_DEPLOY_OPTIONS)]
        choice = {"kind": "jenkins_job", "question": "Which Jenkins jobs should run?", "reason": reason, "options": rows, "multi": True}
        raise _Stop(Outcome("choice", intent, resolutions=[*self.resolutions, asked], choice=choice))

    def _deploy_steps(self, intent: str, targets: list[tuple[str, str]], named: list[Target]) -> list[dict[str, Any]] | Outcome:
        """Builds for every pipeline, then one check for each service. Each service gets its own tag."""
        slots = self.slots
        targets = list(dict(targets).items())
        for job, _ in targets:
            if never_touch(job):
                return Outcome("refused", intent, reply=f"{job} is on the never-touch list. The agent does not run it.")
        jobs = [job for job, _ in targets]
        self._bind("job", jobs[0], self.resolutions[-1].rule, env=env_of(jobs[0]), jobs=jobs)
        rows = [(job, self.registry.services.get(owner) or _service_for_job(self.registry, job)) for job, owner in targets]
        services = {svc.name: svc for _, svc in rows if svc is not None}
        if services:
            first = next(iter(services))
            self.slots.service = first
            self._bind("service", first, "job_owner")
        asked_tags = {t.slots.service: t.slots.tag for t in named if t.slots.service}
        tags: dict[tuple[str, bool], str] = {}
        asked_branch = _BRANCH.search(slots.question)
        branch = (asked_branch.group(1) or asked_branch.group(2)) if asked_branch else ""
        steps: list[dict[str, Any]] = []
        for job, service in rows:
            name = service.name if service else ""
            own = replace(slots, tag=asked_tags.get(name, slots.tag))
            live = env_of(job) in PROD_ENVS
            tag = ""
            if live or own.tag or (own.refers_tag and self._bound("tag")):
                key = (name or job, live)
                if key not in tags:
                    many = len({svc.name if svc else job for job, svc in rows}) > 1
                    tag_res = resolve_tag(own, service, lambda repo: _raise_on_error(self.providers.tags(repo)), self._bound("tag"))
                    picked = self._settle(tag_res, intent, f"Which image tag should be deployed for {name or job}?" if many else "", pin=f"tag:{name or job}" if many else "")
                    tags[key] = "" if picked.extra.get("keep_job_tag") else picked.name
                    if tags[key]:
                        self._bind("tag", tags[key], self.resolutions[-1].rule)
                tag = tags[key]
            args = {"service": name, **({"TAG": tag, "tag": tag} if tag else {}), **({"BRANCH": branch, "branch_asked": "yes"} if branch else {})}
            if tag:
                steps.append({"tool": "jenkins.set_tag", "tier": "T1", "job": job, "args": dict(args)})
            steps.append({"tool": "jenkins.build", "tier": "T1", "job": job, "args": dict(args)})
        # Production containers are monitored together, so one check covers all of them.
        live = [svc.name for job, svc in rows if svc is not None and env_of(job) in PROD_ENVS]
        checks = [name for name in services if name not in live] + (["production"] if len(set(live)) > 1 else live[:1])
        steps += [{"tool": "obs.verify_release", "tier": "T1", "args": {"service": name}} for name in checks]
        return steps

    def _release(self, intent: str) -> Outcome:
        """Release workflows keep the console's own steps; the decision fixes the service and the jobs they may touch."""
        low = self.slots.question.lower()
        if re.search(r"\bfull production release\b|\bperform a full\b", low):
            workflow, services, tags = "full_production_release", [], {}
        else:
            workflow = "patch_release" if "patch" in low else ("rollback" if re.search(r"roll ?back", low) else "single_service_release")
            services, tags = self._release_services(intent, workflow)
        service = services[0] if services else None
        if workflow == "rollback" and self.slots.env in {"dev", "staging"}:
            # The rollback workflow changes production. Staging goes back by deploying the older image.
            raise _Stop(
                Outcome(
                    "reply", intent, resolutions=list(self.resolutions),
                    reply=f"The rollback workflow works on production only, and you named {self.slots.env}. Nothing was started.",
                    ask={"question": f"Which image tag should {service.name if service else 'the service'} go back to in {self.slots.env}?", "suggestions": []},
                )
            )
        allowed: list[str] = []
        for svc in services or self.registry.services.values():
            allowed.extend(svc.prod_deploy_jobs)
            if svc.patch_build_job:
                allowed.append(svc.patch_build_job)
        return Outcome(
            "delegate",
            intent,
            workflow=workflow,
            constraints={
                "allowed_tools": sorted(TOOLS_BY_INTENT["release"]),
                "allowed_jobs": sorted(set(allowed)),
                "service": service.name if service else "",
                "tag": self.slots.tag,
                **(
                    {
                        "services": [svc.name for svc in services],
                        "tags": tags,
                        # A plan that leaves one of them out is refused, so a smaller release never looks like the whole.
                        **({"required_jobs": {svc.name: _release_jobs(svc, workflow) for svc in services}} if workflow != "rollback" else {}),
                    }
                    if len(services) > 1
                    else {}
                ),
            },
        )

    def _release_services(self, intent: str, workflow: str) -> tuple[list[Service], dict[str, str]]:
        """Every service a release order names, each with its own tag. A name that fits no service is asked about: the
        release is never quietly made smaller."""
        slots = self.slots
        if "service" in self.pinned:
            return self._one_service(intent)
        targets = named_targets(slots, self.registry, [])
        known = {t.slots.service: t.slots.tag for t in targets if t.slots.service}
        unknown = [t.label for t in targets if not t.slots.service and not _AFTER_RELEASE.match(t.label)]
        order = {"patch_release": "patch release for", "rollback": "rollback"}.get(workflow, "full release for")

        def again(names: dict[str, str]) -> str:
            return f"{order} {_and([f'{name} {tag}'.strip() for name, tag in names.items()])}"

        def ask(reply: str, question: str, suggestions: list[str]) -> _Stop:
            return _Stop(Outcome("reply", intent, resolutions=list(self.resolutions), reply=reply, ask={"question": question, "suggestions": suggestions}))

        if known and unknown:
            meant = {word: _closest_name(word, self.registry) for word in unknown}
            said = {t.label: t.slots.tag for t in targets}
            corrected = {**known, **{name: said[word] for word, name in meant.items() if name}}
            raise ask(
                f"No service is called {_and([repr(word) for word in unknown])}, so nothing was started. I recognised {_and(list(known))}.",
                f"Which service is {_and([repr(word) for word in unknown])}?",
                list(dict.fromkeys([*([again(corrected)] if all(meant.values()) else []), again(known)])),
            )
        if not known:
            mentioned = named_services(slots.question, self.registry)
            if len(mentioned) > 1:
                everyone = {name: "" for name in mentioned}
                raise ask(
                    f"You named {_and(mentioned)}, but I could not tell whether all of them should be released. Nothing was started.",
                    "Which services should be released?",
                    [again(everyone), *[again({name: ""}) for name in mentioned[:3]]],
                )
            return self._one_service(intent)
        services: list[Service] = []
        for name in known:
            chosen = Candidate(name, 100, "named in the question")
            self.resolutions.append(resolve("service", [chosen], exact=chosen))
            services.append(self.registry.services[name])
        slots.service = services[0].name
        self._bind("service", slots.service, "exact")
        return services, {name: tag for name, tag in known.items() if tag}

    def _one_service(self, intent: str) -> tuple[list[Service], dict[str, str]]:
        service = self._service(intent)
        return ([service] if service else []), {}

    def _logs(self, intent: str) -> list[dict[str, Any]]:
        service = self._service(intent)
        assert service is not None
        if not service.logs.container:
            if self.slots.live_service == service.name:
                hosts = ", ".join(self.slots.live_hosts) or "its host"
                raise _Stop(Outcome("reply", intent, resolutions=list(self.resolutions), reply=f"{service.name} is running on {hosts}, but Loki has no logs for it (no container label {service.name}), so there are no log lines to read. Its metrics can be read: ask \"Why is {service.name} slow in the last hour?\""))
            raise _Stop(Outcome("reply", intent, reply=f"{service.name} has no Loki labels in services.yaml (logs.app and logs.container), so its logs cannot be read without guessing. Add them and ask again."))
        ds = self._datasource("logs", service, intent)
        query = "error" if self.slots.wants_errors else ""
        return [
            {
                "tool": "logs.search",
                "tier": "T0",
                "args": {
                    "service": service.name,
                    "app": service.logs.app,
                    "container": service.logs.container,
                    "datasource_uid": ds.extra.get("uid", ""),
                    "datasource": ds.name,
                    **({"query": query} if query else {}),
                    "question": self.slots.question,
                },
            }
        ]

    def _metrics(self, intent: str) -> list[dict[str, Any]]:
        service = self._service(intent)
        assert service is not None
        ds = self._datasource("metrics", service, intent)
        container = service.logs.container or (service.containers[0] if service.containers else service.name)
        hosts = self._hosts_for(service)
        return [
            {
                "tool": "prom.query",
                "tier": "T0",
                "args": {
                    "service": service.name,
                    "container": container,
                    "datasource_uid": ds.extra.get("uid", ""),
                    "datasource": ds.name,
                    **({"instances": ",".join(hosts)} if hosts else {}),
                    "question": self.slots.question,
                },
            }
        ]

    def _datasource(self, kind: str, service: Service, intent: str) -> Candidate:
        listing = self.providers.grafana()
        res = resolve_datasource(kind, self.slots, service, listing.items, self._bound("datasource"), listing.error)
        chosen = self._settle(res, intent)
        uid = str(chosen.extra.get("uid") or "")
        if uid:
            try:
                healthy = self.providers.datasource_ok(uid)
            except Exception:
                healthy = False
            if not healthy:
                raise _Stop(Outcome("reply", intent, resolutions=list(self.resolutions), reply=f"The Grafana datasource {chosen.name} is not answering, so no {kind} were read. No other datasource was tried in its place."))
        self._bind("datasource", chosen.name, self.resolutions[-1].rule, kind=kind, uid=uid)
        return chosen

    def _health(self, intent: str) -> list[dict[str, Any]]:
        service = self._service(intent, required=False)
        return [{"tool": "obs.service_health", "tier": "T0", "args": {"service": service.name if service else "all"}}]

    def _azure(self, intent: str) -> list[dict[str, Any]]:
        listing = self.providers.groups()
        if listing.error and not listing.items:
            raise _Stop(Outcome("reply", intent, reply=f"Azure resource groups could not be listed. {listing.error}"))
        res = resolve_group(self.slots, listing.items, self.slots.question, self._bound("resource_group") or self._bound("machine"))
        if res.outcome == "none" and "resource_group" not in self.pinned:
            # No group named or hinted: the question is about the whole subscription.
            whole = Candidate("subscription", 100, "no group named, so the whole subscription")
            self.resolutions.append(Resolution("resource_group", "pick", 100, "no_scope_named", whole, []))
            return [{"tool": "azure.health", "tier": "T0", "args": {"group": ""}}]
        chosen = self._settle(res, intent)
        self._bind("resource_group", chosen.name, self.resolutions[-1].rule)
        return [{"tool": "azure.health", "tier": "T0", "args": {"group": chosen.name}}]

    def _cost_review(self, intent: str) -> list[dict[str, Any]]:
        """One read of every Azure resource, its usage and its cost over the period the question names (90 days when it
        names none). It changes nothing; the console writes the report."""
        q = self.slots.question.lower()
        named, unclear = read_period(self.slots.question)
        if unclear:
            # A period that is named is never replaced by the default one.
            raise _Stop(Outcome("reply", intent, resolutions=list(self.resolutions), reply=unclear["reply"], ask={"question": unclear["question"], "suggestions": unclear["suggestions"]}))
        args: dict[str, str] = {**period_args(named), "pdf": "yes"}
        group = self._bound("resource_group")
        if group and re.search(r"\b(that|this|same) (group|resource group)\b", q):
            args["group"] = group.get("name", "")
        self.resolutions.append(
            Resolution("window", "pick", 100, "named" if named else "default_90_days",
                       Candidate(named["label"], 100, named["note"] or "the period the question names") if named
                       else Candidate(f"the last {DEFAULT_DAYS} days", 100, f"no period named, so the last {DEFAULT_DAYS} days"), [])
        )
        return [{"tool": "azure.cost_review", "tier": "T0", "args": args}]

    def _cost(self, intent: str) -> list[dict[str, Any]]:
        named, unclear = read_period(self.slots.question)
        if unclear or (named and not is_month_to_date(named)):
            return self._cost_review(intent)  # cost.query reads the current month only
        return [{"tool": "cost.query", "tier": "T0", "args": {"month": datetime.now(timezone.utc).strftime("%Y-%m")}}]

    def _jenkins_read(self, intent: str) -> list[dict[str, Any]]:
        build = resolve_build(self.slots.question) or ""
        args: dict[str, str] = {"question": self.slots.question, **({"build": build} if build else {})}
        job = ""
        if self.slots.job_mention:
            job = self.slots.job_mention
        elif self.slots.service or self.slots.service_candidates or self.slots.refers_job:
            listing = self.providers.jobs()
            res = resolve_job(self.slots, listing.items, self.registry, self._bound("job"), listing.error)
            if res.outcome != "none" or "jenkins_job" in self.pinned:
                job = self._settle(res, intent).name
        if job:
            self._bind("job", job, "jenkins_read", env=env_of(job))
        return [{"tool": "jenkins.query", "tier": "T0", "job": job, "args": args}]

    def _machine(self, intent: str, required: bool = True) -> Optional[str]:
        listing = self.providers.fleet()
        question = self.slots.question
        if self.slots.service and not re.search(r"\b(db|database|mongo|postgres|redis)\b", question.lower()):
            question = f"{question} app"
        res = resolve_machine(self.slots, listing.items, self._bound("machine"), question)
        if res.outcome == "none" and not required and "machine" not in self.pinned:
            return None
        chosen = self._settle(res, intent)
        self._bind("machine", chosen.name, self.resolutions[-1].rule)
        return chosen.name

    def _ssh(self, intent: str) -> Outcome:
        machine = self._machine(intent)
        return Outcome("delegate", intent, workflow="ssh", constraints={"allowed_tools": sorted(TOOLS_BY_INTENT["ssh"]), "machine": machine, "writes": True})

    def _operate(self, intent: str) -> Outcome:
        """Any change no dedicated workflow covers. Claude writes the commands; every write is tiered,
        blocked commands are refused, and a member's writes wait for an admin."""
        # "create an azure vm", "delete the jenkins job", "add a dns record" change a cloud or Jenkins, not a server we run.
        elsewhere = _NOT_ON_A_SERVER.search(self.slots.question)
        named = resolve_machine(self.slots, list(self.providers.fleet().items or []), None, self.slots.question)
        machine = self._machine(intent, required=False) if not elsewhere or named.rule == "exact" else None
        constraints: dict[str, Any] = {"allowed_tools": sorted(TOOLS_BY_INTENT["operate"]), "writes": True}
        if machine:
            constraints["machine"] = machine
        if self.slots.service:
            constraints["service"] = self.slots.service
        return Outcome("delegate", intent, workflow="operation", constraints=constraints)

    def _containers(self, intent: str) -> list[dict[str, Any]]:
        low = self.slots.question.lower()
        action = "restart" if "restart" in low else "stop" if re.search(r"\bstop\b", low) else "start"
        service = self._service(intent, required=False)
        available = list(service.containers) if service and service.containers else ([service.logs.container] if service and service.logs.container else [])
        named = [c for c in available if re.search(rf"(?<![a-z0-9_.-]){re.escape(c.lower())}(?![a-z0-9_.-])", low)]
        loose = re.findall(r"\b(?:container|containers)\s+([a-z0-9][a-z0-9_.-]{2,60})", low)
        if named:
            # The longest exact name wins ("sproutsbackend-consumers" over "sproutsbackend").
            longest = max(len(c) for c in named)
            targets = [c for c in named if len(c) == longest]
            self.resolutions.append(Resolution("container", "pick", 100, "exact", Candidate(targets[0], 100, "named in the question"), []))
        elif len(available) > 1:
            options = [Candidate(f"All {len(available)} containers of {service.name}", 50, "every container in services.yaml", extra={"targets": available})]  # type: ignore[union-attr]
            options += [Candidate(c, 50, "a container of this service") for c in available]
            res = self._settle(Resolution("container", "ask", 70, "tie", None, options, reason="This service runs more than one container."), intent, "Which container?")
            targets = list(res.extra.get("targets") or [res.name])
        else:
            targets = available or loose
        if not targets:
            raise _Stop(Outcome("reply", intent, resolutions=list(self.resolutions), reply="Name the service or container to " + action + ". Nothing was planned."))
        machine = self._container_server(intent, targets)
        return [
            {"tool": "vm.containers", "tier": "T1", "args": {"machine": machine or "", "action": action, "targets": "||".join(targets), "service": service.name if service else ""}},
            {"tool": "vm.status", "tier": "T0", "args": {"machine": machine or "", "service": targets[0]}},
        ]

    def _container_server(self, intent: str, targets: list[str]) -> Optional[str]:
        """The server that is named. When none is, only servers where the container runs now are offered."""
        machines = list(self.providers.fleet().items or [])
        hosts = {str(h).lower() for row in self._live()[0] if row.get("name") in targets for h in row.get("hosts") or []}
        running = [
            str(m.get("id"))
            for m in machines
            if m.get("id") and hosts & {str(m["id"]).lower(), *[str(h).lower() for h in m.get("host_hints") or []]}
        ]
        res = resolve_machine(self.slots, machines, self._bound("machine"), self.slots.question)
        if running and not res.certain and "machine" not in self.pinned:
            rows = [Candidate(one, 60, f"{targets[0]} runs here now") for one in dict.fromkeys(running)]
            self._settle(Resolution("machine", "ask", 69, "where_it_runs", None, rows, reason=f"The order names no server. {_and(targets)} runs on {'this one' if len(rows) == 1 else 'these'} now."), intent)
        return self._machine(intent)

    def _edge(self, intent: str) -> Outcome:
        machine = self._machine(intent, required=False)
        return Outcome("delegate", intent, workflow="edge", constraints={"allowed_tools": ["edge.instruct"], "machine": machine or "", "writes": False})

    def _remediate(self, intent: str) -> Outcome:
        failure = self.context.get("last_failure")
        named = self.slots.service or self.slots.live_service
        # "fix nginx on sprouts-test-app": the loop starts by reading that server. A server that is not certain is
        # left to the loop, which finds it from the evidence.
        found = resolve_machine(self.slots, list(self.providers.fleet().items or []), None, self.slots.question)
        machine = found.chosen.name if found.certain and found.chosen and found.rule == "exact" else ""
        if failure and (named or machine):
            about = {str(failure.get("service") or ""), str((failure.get("args") or {}).get("service") or ""), str((failure.get("args") or {}).get("machine") or ""), str(failure.get("machine") or "")}
            if not {named, machine} & (about - {""}):
                failure = None  # the last failure is about something else than what this order names
        if not failure and not (machine or self.slots.live_service or self.slots.service or self.slots.service_candidates or re.search(r"\b(vm|server|jenkins|azure|grafana|container)\b", self.slots.question.lower())):
            return Outcome("reply", intent, reply="Nothing has failed in this chat yet. Tell me what to fix: the service, server, or job, and what is wrong.")
        service = None
        if not failure and (named or self.slots.service_candidates or not machine):
            service = self._service(intent, required=False)
        job = ""
        if not failure and re.search(r"\b(?:deploy\w*|builds?|pipelines?|jobs?)\b", self.slots.question, re.I):
            # "fix the sprouts backend dev deploy": the loop reads that pipeline's last build first.
            found_job = resolve_job(replace(self.slots), list(self.providers.jobs().items or []), self.registry, self._bound("job"))
            job = found_job.chosen.name if found_job.certain and found_job.chosen else ""
        return Outcome(
            "remediate",
            intent,
            workflow="fix",
            constraints={**({"job": job} if job else {}), **({"machine": machine} if machine else {}), "failure": failure or {}, "service": service.name if service else (failure or {}).get("service", ""), "question": self.slots.question},
        )

    def _reply(self, intent: str) -> Outcome:
        return Outcome("delegate", intent, workflow="reply", constraints={"allowed_tools": [], "writes": False})

    def _other(self, intent: str) -> Outcome:
        return Outcome("delegate", "other", workflow="question", constraints={"allowed_tools": sorted(TOOLS_BY_INTENT["other"]), "writes": False})


# Module helpers -------------------------------------------------------------------------------------


def _and(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def _raise_on_error(listing) -> list[str]:
    if listing.error and not listing.items:
        raise RuntimeError(listing.error)
    return listing.items


def _owner(registry: ServiceRegistry, job: str, service: Optional[Service], extra: dict[str, Any]) -> str:
    """The service a pipeline deploys, so its own health is checked. "enrichment new" is not the enrichment service."""
    if service is not None and (job in service.prod_deploy_jobs or job == service.staging_deploy_job):
        return service.name
    said = (extra.get("services") or {}).get(job)
    return said if said is not None else (service.name if service else "")


def _tidy_space(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip(" ,.;")


def _service_for_job(registry: ServiceRegistry, job: str) -> Optional[Service]:
    for svc in registry.services.values():
        if job in svc.prod_deploy_jobs or job in {svc.staging_deploy_job, svc.patch_build_job, svc.staging_build_job}:
            return svc
    return None


def _rule_text(res: Resolution) -> str:
    return {
        "tie": "Two options scored the same.",
        "gap_below_25": "The best match is not far enough ahead of the next one.",
        "weak_match": "Nothing matched strongly.",
        "tag_not_named": "No tag was named.",
    }.get(res.rule, "")


def _intent_resolution(slots: Slots) -> Resolution:
    cands = [Candidate(row["intent"], int(row["score"]), LABELS.get(row["intent"], row["intent"])) for row in slots.intent_candidates]
    if slots.intent_confidence >= 100:
        chosen = Candidate(slots.intent, 100, slots.intent_rule)
        return Resolution("intent", "pick", 100, slots.intent_rule or "clear_winner", chosen, cands)
    if not cands:
        cands = [Candidate(slots.intent, slots.intent_confidence, LABELS.get(slots.intent, slots.intent))]
    # A write the words only half support also offers a plain answer instead.
    if not any(c.name == "reply" for c in cands):
        cands.append(Candidate("reply", 0, LABELS["reply"]))
    options = [Candidate(c.name, c.score, LABELS.get(c.name, c.name)) for c in cands]
    return Resolution("intent", "ask", slots.intent_confidence, slots.intent_rule or "weak_match", None, options, reason=_intent_reason(slots))


def _intent_reason(slots: Slots) -> str:
    names = [LABELS.get(row["intent"], row["intent"]).lower() for row in slots.intent_candidates[:2]]
    if len(names) == 2:
        return f"The question could mean {names[0]} or {names[1]}."
    return "The question does not clearly say what to do."


_TIER_ORDER = {"T0": 0, "T1": 1, "T2": 2, "T3": 3}
_FILTERS = frozenset({"grep", "egrep", "head", "tail", "wc", "sort", "uniq", "awk", "cut", "less", "jq", "column", "tr"})


def _pipeline_tier(segment: str) -> tuple[str, str]:
    from app.policy.classifier import classify, filter_problem, split_pipes

    parts = split_pipes(segment)
    if any(not part for part in parts):
        return "T3", "empty command in a pipe"
    first = classify(parts[0], system="vm")
    tier, why = first.tier.value, first.reason
    for part in parts[1:]:
        words = part.split()
        head = words[0]
        if head in _FILTERS:
            problem = filter_problem(part)
            if problem:
                return "T3", problem
            continue
        if head == "xargs":
            # xargs runs the command after its flags once per input line; only a read is allowed there.
            rest = [w for w in words[1:] if not w.startswith("-") and w != "{}"]
            if not rest:
                return "T3", "xargs without a command"
            inner = classify(" ".join(rest), system="vm")
            if inner.tier.value != "T0":
                return "T3", f"xargs into a change ({rest[0]})"
            continue
        return "T3", f"pipe into {head}"
    if re.search(r"(^|\s)-delete\b|-exec\s+rm\b", segment) and _TIER_ORDER[tier] < 2:
        return "T2", "find that deletes files"
    return tier, why


def ssh_tier(command: str) -> tuple[str, str]:
    """Tier of a shell line. Pipes into read-only filters (or xargs into a read) keep the first command's tier;
    `a && b` takes the higher tier of the two. `;`, a lone `&`, backticks, `$( )`, redirection and new lines are refused."""
    text = (command or "").strip()
    # "2>&1" only joins the error output to the output: it is not a redirection to a file.
    text = re.sub(r"\s+2>&1(?=\s*(\||&&|$))", "", text)
    if not text:
        return "T3", "empty command"
    if re.search(r"[;`<>\n]|\$\(|(?<!&)&(?!&)", text):
        return "T3", "command chaining or redirection"
    worst = ("T0", "vm allow-listed read")
    for segment in text.split("&&"):
        tier, why = _pipeline_tier(segment.strip())
        if _TIER_ORDER.get(tier, 3) > _TIER_ORDER.get(worst[0], 3):
            worst = (tier, why)
    return worst


def _release_jobs(service: Service, workflow: str) -> list[str]:
    return [*([service.patch_build_job] if workflow == "patch_release" and service.patch_build_job else []), *service.prod_deploy_jobs]


# "... and monitor the containers" is what the person wants done with the release, not one more service.
_AFTER_RELEASE = re.compile(r"(?:monitor|watch|verify|check|send|mail|email|notify|report|tell|let|make|show|update|give|keep|roll|rollback|wait|confirm|use|using|if|when|once|after)\b", re.I)


def _closest_name(word: str, registry: ServiceRegistry) -> str:
    """The service a misspelt name most likely means, or an empty string."""
    from difflib import SequenceMatcher

    best, name = max(((SequenceMatcher(None, compact(word), compact(label)).ratio(), svc.name) for svc in registry.services.values() for label in service_labels(svc)), default=(0.0, ""))
    return name if best >= 0.8 else ""


def _is_release_script(args: dict[str, Any]) -> bool:
    return (
        args.get("machine") == "sprouts-test-db"
        and args.get("name") in {"release_branch.sh", "azure-release.sh"}
        and bool(re.fullmatch(r"release/\d+\.\d+\.\d+", str(args.get("tag") or "")))
    )


def validate_steps(intent: str, constraints: dict[str, Any], steps: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Check a delegated plan. Every rejected step is listed with its reason; an empty list means it may run."""
    allowed = set(constraints.get("allowed_tools") or TOOLS_BY_INTENT.get(intent, frozenset()))
    jobs = set(constraints.get("allowed_jobs") or [])
    machine = constraints.get("machine") or ""
    writes = constraints.get("writes", True)
    rejected: list[dict[str, str]] = []
    for index, step in enumerate(steps, start=1):
        tool = str(step.get("tool") or "")
        args = step.get("args") or {}
        if tool == "plan.hold":
            continue
        if tool not in allowed:
            rejected.append({"step": str(index), "tool": tool, "reason": f"{tool} is not allowed for a {intent} question"})
            continue
        if tool in WRITE_TOOLS and writes is False:
            rejected.append({"step": str(index), "tool": tool, "reason": "this question does not allow writes"})
            continue
        if tool == "vm.run_script" and (constraints.get("service") or not _is_release_script(args)):
            rejected.append({"step": str(index), "tool": tool, "reason": "only a full production release runs the two release scripts, with a tag like release/0.01.29"})
            continue
        job = str(step.get("job") or "")
        if job and jobs and job not in jobs:
            rejected.append({"step": str(index), "tool": tool, "reason": f"{job} is not a job of the resolved service"})
            continue
        if job and never_touch(job):
            rejected.append({"step": str(index), "tool": tool, "reason": f"{job} is on the never-touch list"})
            continue
        if machine and args.get("machine") and args.get("machine") != machine:
            rejected.append({"step": str(index), "tool": tool, "reason": f"server {args.get('machine')} is not the resolved server {machine}"})
            continue
        if tool == "vm.ssh":
            command = str(args.get("command") or "")
            if command:
                tier, why = ssh_tier(command)
                if tier == "T3":
                    rejected.append({"step": str(index), "tool": tool, "reason": f"blocked command ({why}): {command[:80]}"})
                    continue
                step["tier"] = tier
    built = {str(step.get("job") or "") for step in steps if step.get("tool") == "jenkins.build"}
    if not any(step.get("tool") == "plan.hold" for step in steps):
        for name, needed in (constraints.get("required_jobs") or {}).items():
            missing = [job for job in needed if job not in built]
            if missing or not needed:
                rejected.append({"step": "0", "tool": "jenkins.build", "reason": f"{name} was asked for, but {', '.join(missing) or 'no pipeline of it'} is not in the plan"})
    return rejected


__all__ = ["Outcome", "Planner", "TOOLS_BY_INTENT", "WRITE_TOOLS", "plan_hash", "tier_of", "validate_steps", "READ_INTENTS", "WRITE_INTENTS"]
