"""The decision service: one place that decides what a chat question means and what may run.

decide()  scores the question (intent and every target) and returns a plan, a choice card, a reply,
          a delegated plan with constraints, a refusal, or a remediation seed.
choose()  resumes the decision graph with the person's pick and returns the next outcome.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
from typing import Any, Optional

from langgraph.types import Command

from app.decide.context import BINDING_KEYS, ChatContextStore
from app.decide.planner import WRITE_TOOLS, Planner, plan_hash, validate_steps
from app.decide.providers import Providers, get_providers
from app.decide.slots import MODEL_TIMEOUT, Slots, extract_rules, extract_with_model, history_messages, make_chat_model, match_live, needs_model
from app.decide.store import DocStore, default_store, now_iso
from app.graphs.checkpoint import checkpointer
from app.graphs.decide import build_graph, config_for, pending_interrupt
from app.registry.schema import ServiceRegistry, load_registry

logger = logging.getLogger(__name__)

DECISIONS = "decisions"
FAST_INTENTS = frozenset({"deploy", "release", "containers"})


def needs_model_for_fast_path(slots: Slots) -> bool:
    """The slot model still helps a deploy, release or container ask the words did not settle."""
    return slots.intent in FAST_INTENTS


class DecisionError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class DecisionService:
    def __init__(
        self,
        store: Optional[DocStore] = None,
        providers: Optional[Providers] = None,
        registry: Optional[ServiceRegistry] = None,
        model: Any = "auto",
        saver: Any = None,
    ) -> None:
        self._store = store
        self._providers = providers
        self._registry = registry
        self._model = model
        self._lock = threading.Lock()
        self.graph = build_graph(self._extract, self._resolve, saver if saver is not None else checkpointer())

    # Wiring ------------------------------------------------------------------

    @property
    def store(self) -> DocStore:
        return self._store or default_store()

    @property
    def providers(self) -> Providers:
        return self._providers or get_providers()

    @property
    def registry(self) -> ServiceRegistry:
        if self._registry is None:
            self._registry = load_registry()
        return self._registry

    @property
    def contexts(self) -> ChatContextStore:
        return ChatContextStore(self.store)

    def model(self) -> Any:
        if self._model == "auto":
            self._model = make_chat_model()
        return self._model

    # Graph nodes -------------------------------------------------------------

    def _extract(self, state: dict[str, Any]) -> dict[str, Any]:
        context = self.contexts.get(state["chat_id"])
        providers = self.providers
        providers.prefetch()  # every list is read in parallel while the words are scored
        jobs = providers.jobs().items
        slots = extract_rules(state["question"], self.registry, jobs)
        live: list[dict[str, Any]] = []
        if not (slots.service or slots.service_candidates):
            # A service that is running but not in services.yaml (qwen36-prod on spark-dd23) is still a service.
            try:
                live = list(providers.services().items or [])
            except Exception:
                live = []
            hit = match_live(slots.question, live)
            if hit:
                slots.live_service = str(hit.get("name") or "")
                slots.live_hosts = [str(h) for h in hit.get("hosts") or []]
                slots.live_logs = bool(hit.get("logs"))
                if slots.intent == "other" and re.search(r"\b(why|what|how|check|look)\b", slots.question.lower()):
                    # "What is going on with qwen36-prod?" reads the service, it is not a free question.
                    slots.intent, slots.intents, slots.intent_confidence, slots.intent_rule = "health", ["health"], 100, "names_running_service"
        svc = self.registry.services.get(slots.service) if slots.service else None
        if svc is not None and svc.acr_repo:
            providers.prefetch([svc.acr_repo])
        # When Claude will plan the whole question, the separate slot-filling call is skipped: one model call, not two.
        if self._claude_plans(slots) and not needs_model_for_fast_path(slots):
            slots.model = "rules"
        elif needs_model(slots, context):
            if not live:
                try:
                    live = list(providers.services().items or [])
                except Exception:
                    live = []
            slots = extract_with_model(
                self.model(), slots, self.registry, context.get("turns") or [], context.get("bindings") or {}, timeout=MODEL_TIMEOUT,
                live_names=[str(row.get("name")) for row in live if row.get("name")],
            )
        else:
            slots.model = "rules"  # the words settled everything; the model call is skipped to save time
        return slots.to_dict()

    def _claude_plans(self, slots: Slots) -> bool:
        """Claude plans every question except an exact deploy, release or container ask (the fast path)."""
        if os.environ.get("DECIDE_PLANNER", "claude").lower() == "rules":
            return False
        return not (slots.intent in FAST_INTENTS and slots.intent_confidence == 100)

    def _resolve(self, state: dict[str, Any]) -> dict[str, Any]:
        context = self.contexts.get(state["chat_id"])
        slots = Slots(**state["slots"])
        pinned = state.get("pinned") or {}
        started = time.time()
        outcome = None
        planner_kind, note = "rules", ""
        if not self._claude_plans(slots):
            outcome = Planner(slots, self.registry, self.providers, context, pinned, memory=self.store).plan()
            if outcome.kind == "plan" or slots.intent in {"deploy", "release"}:
                # Deploys and releases keep the rules planner: tags, jobs and never-touch checks live there.
                planner_kind, note = ("fast_path", "exact ask with every target bound") if outcome.kind == "plan" else ("rules", "deploy and release choices come from the rules")
            else:
                outcome = None
        if outcome is None:
            model = self.model()
            if model is not None:
                from app.decide.claude_planner import plan_with_claude
                from app.decide.snapshot import build_snapshot, console_inventory

                snap = build_snapshot(self.providers, self.registry, context, console_inventory())
                turns = (context.get("turns") or [])[:-1]
                outcome, note = plan_with_claude(model, slots.question, snap, history_messages(turns[-6:]), pinned)
                planner_kind = "claude" if outcome is not None else "rules_fallback"
            else:
                planner_kind, note = "rules_fallback", "no planning model is configured"
            if outcome is None:
                outcome = Planner(slots, self.registry, self.providers, context, pinned, memory=self.store).plan()
                if model is not None:
                    slots.model = "rules_fallback"
            else:
                slots.intent = outcome.intent
        body = outcome.to_dict()
        body["bindings"] = outcome.bindings
        body["slots"] = slots.to_dict()
        body["planner"] = planner_kind
        body["planner_note"] = note
        body["plan_ms"] = int((time.time() - started) * 1000)
        return body

    # Public API ----------------------------------------------------------------

    def decide(self, chat_id: str, question: str, principal: dict[str, Any], client_turn_id: str = "") -> dict[str, Any]:
        if not chat_id or not (question or "").strip():
            raise DecisionError(400, "chat_id and question are required")
        if client_turn_id:
            found = self.store.find(DECISIONS, {"chat_id": chat_id, "client_turn_id": client_turn_id}, limit=1)
            if found:
                return found[0]
        decision_id = self.store.next_id("D")
        self.contexts.update(chat_id, lambda ctx: (ChatContextStore.add_turn(ctx, "user", question), ctx.__setitem__("open_choice", None)), owner=principal.get("user_id", ""))
        state = {"decision_id": decision_id, "chat_id": chat_id, "question": question, "pinned": {}, "asked": []}
        self.graph.invoke(state, config_for(decision_id))
        return self._finish(decision_id, chat_id, question, principal, client_turn_id, created=True)

    def choose(self, chat_id: str, choice_id: str, option_id: str, principal: dict[str, Any]) -> dict[str, Any]:
        found = self.store.find(DECISIONS, {"chat_id": chat_id, "choice.choice_id": choice_id}, limit=1)
        if not found:
            raise DecisionError(404, "That choice is not open in this chat.")
        decision = found[0]
        if decision.get("status") != "awaiting_choice":
            raise DecisionError(409, "That choice was already answered or cancelled.")
        if principal.get("role") != "admin" and principal.get("user_id") != decision.get("requested_by"):
            raise DecisionError(403, "Only the person who asked, or an admin, can answer this choice.")
        choice = decision.get("choice") or {}
        option = next((o for o in choice.get("options") or [] if o.get("id") == option_id), None)
        if option is None:
            raise DecisionError(400, f"{option_id} is not one of the offered options.")
        # Only the version that won the claim resumes the graph, so two clicks never run two plans.
        if not self.store.claim(DECISIONS, decision["id"], {"status": "awaiting_choice", "choice.choice_id": choice_id}, {"status": "resuming"}):
            raise DecisionError(409, "That choice was already answered.")
        answer = {"kind": choice.get("kind"), "name": option["name"], "extra": option.get("extra") or {}}
        try:
            from app.decide import memory

            memory.record(self.store, str(choice.get("kind") or ""), decision.get("question", ""), option["name"], principal.get("user_id", ""))
        except Exception as exc:  # memory only ranks future choices; it never blocks this one
            logger.info("choice memory not saved error=%s", type(exc).__name__)
        self.graph.invoke(Command(resume=answer), config_for(decision["id"]))
        answered = list(decision.get("answers") or []) + [{"choice_id": choice_id, "kind": choice.get("kind"), "option": option["name"], "by": principal.get("user_id", ""), "at": now_iso()}]
        return self._finish(decision["id"], chat_id, decision.get("question", ""), principal, decision.get("client_turn_id", ""), created=False, answers=answered, requested_by=decision.get("requested_by"))

    def cancel_choice(self, chat_id: str, choice_id: str, principal: dict[str, Any]) -> dict[str, Any]:
        found = self.store.find(DECISIONS, {"chat_id": chat_id, "choice.choice_id": choice_id}, limit=1)
        if not found:
            raise DecisionError(404, "That choice is not open in this chat.")
        decision = found[0]
        if not self.store.claim(DECISIONS, decision["id"], {"status": "awaiting_choice"}, {"status": "cancelled", "cancelled_at": now_iso()}):
            raise DecisionError(409, "That choice was already answered or cancelled.")
        self.contexts.update(chat_id, lambda ctx: ctx.__setitem__("open_choice", None))
        return self.get(decision["id"]) or decision

    def get(self, decision_id: str) -> Optional[dict[str, Any]]:
        return self.store.get(DECISIONS, decision_id)

    def submit_steps(self, decision_id: str, steps: list[dict[str, Any]]) -> dict[str, Any]:
        """A delegated decision's steps, written by the console's planner, checked before anything runs."""
        decision = self.get(decision_id)
        if not decision:
            raise DecisionError(404, "Unknown decision.")
        if decision.get("kind") != "delegate":
            raise DecisionError(409, "Only a delegated decision takes planned steps.")
        clean = []
        for index, step in enumerate(steps[:8], start=1):
            tool = str(step.get("tool") or "")
            clean.append({"id": index, "tool": tool, "tier": "T1" if tool in WRITE_TOOLS else "T0", "job": str(step.get("job") or ""), "args": {k: str(v) for k, v in (step.get("args") or {}).items()}, "confidence": 100})
        rejected = validate_steps(decision.get("intent", "other"), decision.get("constraints") or {}, clean)
        if rejected:
            return {"ok": False, "rejected": rejected, "plan_hash": ""}
        digest = plan_hash(clean)
        self.store.put(DECISIONS, decision_id, {**_strip(decision), "steps": clean, "plan_hash": digest, "status": "planned", "needs_approval": _needs_approval(clean, decision.get("requester_role", "member"))})
        return {"ok": True, "rejected": [], "plan_hash": digest, "steps": clean}

    # Internals ---------------------------------------------------------------

    def _finish(
        self,
        decision_id: str,
        chat_id: str,
        question: str,
        principal: dict[str, Any],
        client_turn_id: str,
        created: bool,
        answers: Optional[list[dict[str, Any]]] = None,
        requested_by: Optional[str] = None,
    ) -> dict[str, Any]:
        config = config_for(decision_id)
        values = self.graph.get_state(config).values
        outcome = dict(values.get("outcome") or {})
        waiting = pending_interrupt(self.graph, decision_id) is not None
        asked = values.get("asked") or []
        bindings = outcome.pop("bindings", {}) or {}
        slots = outcome.pop("slots", values.get("slots") or {})
        kind = outcome.get("kind", "reply")
        choice = outcome.get("choice")
        if kind == "choice" and waiting and choice:
            choice = {**choice, "choice_id": f"{decision_id}-c{len(asked) + 1}"}
        elif kind == "choice":
            # The graph stopped asking (too many questions in a row); say so instead of guessing.
            kind, choice = "reply", None
            outcome["reply"] = "I could not settle this question after several choices. Ask it again with the service, environment and target named."
        requester_role = principal.get("role", "member") if created else (self.get(decision_id) or {}).get("requester_role", "member")
        steps = outcome.get("steps") or []
        status = {"plan": "planned", "choice": "awaiting_choice", "delegate": "awaiting_steps"}.get(kind, "closed")
        existing = self.get(decision_id) or {}
        doc = {
            **_strip(existing),
            "chat_id": chat_id,
            "client_turn_id": client_turn_id,
            "question": question,
            "requested_by": requested_by or existing.get("requested_by") or principal.get("user_id", ""),
            "requester_role": requester_role,
            "kind": kind,
            "status": status,
            "intent": outcome.get("intent", ""),
            "confidence": outcome.get("confidence", 0),
            "slots": slots,
            "resolutions": outcome.get("resolutions") or [],
            "steps": steps,
            "plan_hash": outcome.get("plan_hash", ""),
            "needs_approval": _needs_approval(steps, requester_role),
            "choice": choice,
            "reply": outcome.get("reply", ""),
            "constraints": outcome.get("constraints") or {},
            "workflow": outcome.get("workflow", ""),
            "answers": answers if answers is not None else existing.get("answers") or [],
            "planner": outcome.get("planner", ""),
            "planner_note": outcome.get("planner_note", ""),
            "plan_ms": outcome.get("plan_ms", 0),
        }
        saved = self.store.put(DECISIONS, decision_id, doc)

        summary = {"decision_id": decision_id, "intent": doc["intent"], "kind": kind, "confidence": doc["confidence"], "at": now_iso()}

        def mutate(ctx: dict[str, Any]) -> None:
            bound_service = ((ctx.get("bindings") or {}).get("service") or {}).get("value")
            new_service = (bindings.get("service") or {}).get("value")
            if new_service and bound_service and new_service != bound_service:
                ChatContextStore.clear_service_bindings(ctx)
            for key, value in bindings.items():
                if key in BINDING_KEYS and value.get("value"):
                    extra = {k: v for k, v in value.items() if k not in {"value", "source"}}
                    ChatContextStore.bind(ctx, key, value["value"], value.get("source", ""), decision_id, **extra)
            ChatContextStore.remember_decision(ctx, summary)
            ctx["open_choice"] = {"decision_id": decision_id, "choice_id": choice["choice_id"], "kind": choice.get("kind")} if choice else None

        self.contexts.update(chat_id, mutate)
        return saved


def _strip(doc: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in (doc or {}).items() if k not in {"_id", "version", "created_at", "updated_at"}}


def _needs_approval(steps: list[dict[str, Any]], role: str) -> bool:
    """The approval rule: an admin's writes run without approval; a member's writes wait for an admin."""
    writes = any(step.get("tier", "T0") != "T0" for step in steps)
    return writes and role != "admin"


_service: Optional[DecisionService] = None


def get_service() -> DecisionService:
    global _service
    if _service is None:
        _service = DecisionService()
    return _service


def set_service(service: Optional[DecisionService]) -> None:
    global _service
    _service = service
