"""Turn scored slots into steps, a choice, a reply, or a delegated plan, for every intent.

A step is produced only when every target it touches was resolved at confidence 100. The first
target that is not certain becomes a choice card; a target that has no candidates becomes a reply
that says why. Nothing here runs a step.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from app.decide.context import binding_is_fresh
from app.decide.intents import LABELS, READ_INTENTS, WRITE_INTENTS
from app.decide.jenkins import env_of, never_touch, resolve_job
from app.decide.providers import Providers
from app.decide.rules import Candidate, Resolution, resolve
from app.decide.slots import Slots
from app.decide.targets import resolve_build, resolve_datasource, resolve_group, resolve_machine, resolve_service, resolve_tag
from app.registry.schema import LokiLabels, Service, ServiceRegistry

# Tools each intent may use. A delegated plan is checked against this list before it runs.
TOOLS_BY_INTENT: dict[str, frozenset[str]] = {
    "deploy": frozenset({"jenkins.set_tag", "jenkins.build", "obs.verify_release"}),
    # acr.promote_gold: a single-service full release tags the chosen image digest GOLD and pushes it before the prod deploy.
    # vm.run_script: a full production release runs release_branch.sh and azure-release.sh on the release server.
    "release": frozenset({"acr.promote_gold", "vm.run_script", "jenkins.set_tag", "jenkins.build", "obs.verify_release", "release.branch", "plan.hold"}),
    "logs": frozenset({"logs.search"}),
    "metrics": frozenset({"prom.query", "grafana.query", "obs.service_health"}),
    "health": frozenset({"obs.service_health", "prom.query"}),
    "azure": frozenset({"azure.health"}),
    "cost": frozenset({"cost.query"}),
    "cost_review": frozenset({"azure.cost_review"}),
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
     "vm.write_file", "vm.edit_file", "vm.cron", "nginx.site", "vm.certbot", "aws.route53_record", "jenkins.create_job", "jenkins.delete_job"}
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
    ) -> None:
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

    def _pinned(self, kind: str) -> Optional[Resolution]:
        pin = self.pinned.get(kind)
        if not pin:
            return None
        chosen = Candidate(pin["name"], 100, "chosen by you", {"chosen": 100}, pin.get("extra") or {})
        return Resolution(kind, "pick", 100, "chosen_by_user", chosen, [chosen])

    def _settle(self, res: Resolution, intent: str, label: str = "") -> Candidate:
        """Record a resolution. Not certain -> choice card; nothing matched -> reply. Both stop the plan."""
        pinned = self._pinned(res.kind)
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
        service: Optional[Service] = None
        if not (slots.job_mention or pinned_job or (slots.refers_job and self._bound("job"))):
            service = self._service(intent)
        elif slots.service:
            service = self.registry.services.get(slots.service)
        bound_job = self._bound("job")
        res = resolve_job(slots, jobs, self.registry, bound_job, listing.error)
        chosen = self._settle(res, intent)
        targets = list(chosen.extra.get("jobs") or [chosen.name])
        if self.resolutions[-1].rule == "bound" and bound_job and bound_job.get("jobs"):
            targets = list(bound_job["jobs"])
        for job in targets:
            if never_touch(job):
                return Outcome("refused", intent, reply=f"{job} is on the never-touch list. The agent does not run it.")
        env = env_of(targets[0])
        if service is None:
            service = _service_for_job(self.registry, targets[0])
        self._bind("job", targets[0], self.resolutions[-1].rule, env=env, jobs=targets)
        if service is not None:
            self.slots.service = service.name
            self._bind("service", service.name, "job_owner")

        tag = ""
        keep = False
        if env in PROD_ENVS or slots.tag or slots.refers_tag:
            tag_res = resolve_tag(slots, service, lambda repo: _raise_on_error(self.providers.tags(repo)), self._bound("tag"))
            picked = self._settle(tag_res, intent)
            keep = bool(picked.extra.get("keep_job_tag"))
            tag = "" if keep else picked.name
            if tag:
                self._bind("tag", tag, self.resolutions[-1].rule)
        name = service.name if service else ""
        steps: list[dict[str, Any]] = []
        for job in targets:
            args = {"service": name, **({"TAG": tag, "tag": tag} if tag else {})}
            if tag:
                steps.append({"tool": "jenkins.set_tag", "tier": "T1", "job": job, "args": dict(args)})
            steps.append({"tool": "jenkins.build", "tier": "T1", "job": job, "args": dict(args)})
        if name:
            steps.append({"tool": "obs.verify_release", "tier": "T1", "args": {"service": name}})
        return steps

    def _release(self, intent: str) -> Outcome:
        """Release workflows keep the console's own steps; the decision fixes the service and the jobs they may touch."""
        low = self.slots.question.lower()
        if re.search(r"\bfull production release\b|\bperform a full\b", low):
            workflow, service = "full_production_release", None
        else:
            workflow = "patch_release" if "patch" in low else ("rollback" if re.search(r"roll ?back", low) else "single_service_release")
            service = self._service(intent)
        allowed: list[str] = []
        for svc in [service] if service else self.registry.services.values():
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
            },
        )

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
        """One read that joins the Azure inventory, VM sizes and prices, actual cost, and host CPU and memory
        over the window asked for (90 days when none is named). It changes nothing; the console writes the report."""
        q = self.slots.question.lower()
        days = 90
        span = re.search(r"\b(\d{1,3})\s*(days?|d)\b", q)
        months = re.search(r"\b(\d{1,2})\s*months?\b", q)
        if span:
            days = int(span.group(1))
        elif months:
            days = int(months.group(1)) * 30
        days = max(1, min(days, 365))
        args: dict[str, str] = {"days": str(days), "pdf": "yes"}
        group = self._bound("resource_group")
        if group and re.search(r"\b(that|this|same) (group|resource group)\b", q):
            args["group"] = group.get("name", "")
        self.resolutions.append(
            Resolution("window", "pick", 100, "named" if (span or months) else "default_90_days",
                       Candidate(f"{days} days", 100, "the window the question named" if (span or months) else "no window named, so the last 90 days"), [])
        )
        return [{"tool": "azure.cost_review", "tier": "T0", "args": args}]

    def _cost(self, intent: str) -> list[dict[str, Any]]:
        month = re.search(r"\b(20\d\d-\d\d)\b", self.slots.question)
        value = month.group(1) if month else datetime.now(timezone.utc).strftime("%Y-%m")
        return [{"tool": "cost.query", "tier": "T0", "args": {"month": value}}]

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
        machine = self._machine(intent, required=False)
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
        machine = self._machine(intent)
        return [
            {"tool": "vm.containers", "tier": "T1", "args": {"machine": machine or "", "action": action, "targets": "||".join(targets), "service": service.name if service else ""}},
            {"tool": "vm.status", "tier": "T0", "args": {"machine": machine or "", "service": targets[0]}},
        ]

    def _edge(self, intent: str) -> Outcome:
        machine = self._machine(intent, required=False)
        return Outcome("delegate", intent, workflow="edge", constraints={"allowed_tools": ["edge.instruct"], "machine": machine or "", "writes": False})

    def _remediate(self, intent: str) -> Outcome:
        failure = self.context.get("last_failure")
        if not failure and not (self.slots.service or self.slots.service_candidates or re.search(r"\b(vm|server|jenkins|azure|grafana|container)\b", self.slots.question.lower())):
            return Outcome("reply", intent, reply="Nothing has failed in this chat yet. Tell me what to fix: the service, server, or job, and what is wrong.")
        service = None
        if not failure:
            service = self._service(intent, required=False)
        return Outcome(
            "remediate",
            intent,
            workflow="fix",
            constraints={"failure": failure or {}, "service": service.name if service else (failure or {}).get("service", ""), "question": self.slots.question},
        )

    def _reply(self, intent: str) -> Outcome:
        return Outcome("delegate", intent, workflow="reply", constraints={"allowed_tools": [], "writes": False})

    def _other(self, intent: str) -> Outcome:
        return Outcome("delegate", "other", workflow="question", constraints={"allowed_tools": sorted(TOOLS_BY_INTENT["other"]), "writes": False})


# Module helpers -------------------------------------------------------------------------------------


def _raise_on_error(listing) -> list[str]:
    if listing.error and not listing.items:
        raise RuntimeError(listing.error)
    return listing.items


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
    from app.policy.classifier import classify

    parts = [part.strip() for part in segment.split("|")]
    if any(not part for part in parts):
        return "T3", "empty command in a pipe"
    first = classify(parts[0], system="vm")
    tier, why = first.tier.value, first.reason
    for part in parts[1:]:
        words = part.split()
        head = words[0]
        if head in _FILTERS:
            if head == "awk" and "system(" in part:
                return "T3", "awk running a command"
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
    return rejected


__all__ = ["Outcome", "Planner", "TOOLS_BY_INTENT", "WRITE_TOOLS", "plan_hash", "tier_of", "validate_steps", "READ_INTENTS", "WRITE_INTENTS"]
