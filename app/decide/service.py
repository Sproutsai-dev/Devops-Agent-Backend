"""The decision service: one place that decides what a chat question means and what may run.

decide()  scores the question (intent and every target) and returns a plan, a choice card, a reply,
          a delegated plan with constraints, a refusal, or a remediation seed.
choose()  resumes the decision graph with the person's pick and returns the next outcome.
"""

from __future__ import annotations

import logging
import os
import copy
import re
import threading
import time
from typing import Any, Optional

from langgraph.types import Command

from app.decide.context import BINDING_KEYS, ChatContextStore
from app.decide.intents import READ_INTENTS
from app.decide.orders import container_order, deploy_order, never_deploys, release_order, split_after_order
from app.decide.planner import WRITE_TOOLS, Planner, plan_hash, validate_steps
from app.decide.progress import begin, doing
from app.decide.providers import Providers, get_providers
from app.decide.slots import MODEL_TIMEOUT, Slots, extract_rules, extract_with_model, history_messages, make_chat_model, match_live, names_longer_live, needs_model
from app.decide.store import DocStore, default_store, now_iso
from app.graphs.checkpoint import checkpointer
from app.graphs.decide import build_graph, config_for, pending_interrupt
from app.registry.schema import ServiceRegistry, current_registry

logger = logging.getLogger(__name__)

DECISIONS = "decisions"
FAST_INTENTS = frozenset({"deploy", "release", "containers"})
# Rules replies that name no target at all. Those go to Claude; a rules reply that explains why a job was left out stays.
MAX_ASK_ROUNDS = int(os.environ.get("DECIDE_MAX_ASK_ROUNDS", "3"))
MAX_PLAN_STEPS = 8
# A full production release sets the tag and builds for every service, so its plan is longer than any other.
MAX_RELEASE_STEPS = 200
RELEASE_WORKFLOWS = frozenset({"full_production_release", "single_service_release", "patch_release", "rollback"})
_DEAD_END = re.compile(r"could not find a service|could not settle|could not plan that question|I can't do that|^No [^\n]* pipeline in Jenkins is named [^\n]*$", re.I)


def needs_model_for_fast_path(slots: Slots) -> bool:
    """The slot model still helps a deploy, release or container order the words did not settle. A question about
    releases ("how does the full release work") is Claude's in one call, without a separate slot call."""
    if slots.intent not in FAST_INTENTS:
        return False
    if os.environ.get("DECIDE_CLAUDE_FIRST", "on").lower() == "off":
        return True
    from app.decide.explain import asks_to_run, edits_a_file, explain_only

    return asks_to_run(slots.question) and not edits_a_file(slots.question) and not explain_only(slots.question)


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
        # A registry given by a test stays. Otherwise a saved change to services.yaml is read at once.
        return self._registry or current_registry()

    @property
    def contexts(self) -> ChatContextStore:
        return ChatContextStore(self.store)

    def model(self) -> Any:
        if self._model == "auto":
            self._model = make_chat_model()
        return self._model

    def fast_model(self) -> Any:
        """A quicker model (DECIDE_FAST_MODEL, e.g. a Sonnet id on Bedrock) for short read questions. None uses the main model."""
        if getattr(self, "_fast", "auto") == "auto":
            name = os.environ.get("DECIDE_FAST_MODEL", "").strip()
            main = self.model()
            # Only next to a real Bedrock model; tests and fakes keep their one model.
            self._fast = make_chat_model(name) if name and type(main).__name__ == "ChatBedrockConverse" else None
        return self._fast

    # Graph nodes -------------------------------------------------------------

    def _extract(self, state: dict[str, Any]) -> dict[str, Any]:
        context = self.contexts.get(state["chat_id"])
        providers = self.providers
        doing("Reading the live lists of services, servers and Jenkins jobs", 6)
        providers.prefetch()  # every list is read in parallel while the words are scored
        jobs = providers.jobs().items
        # "deploy X to staging and restart nginx": the second order never lends its words to the first.
        slots = extract_rules(self._first_order(state["question"])[0], self.registry, jobs)
        live: list[dict[str, Any]] = []
        if slots.service and slots.intent in READ_INTENTS | {"other"}:
            # A read of a running container whose name only contains a registry alias is about that container.
            try:
                hit = match_live(slots.question, list(providers.services().items or []))
            except Exception:
                hit = None
            if names_longer_live(slots.question, self.registry.services[slots.service], hit):
                slots.service = ""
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
        from app.decide.audit import fix_target, is_audit_order

        if fix_target(slots.question) or is_audit_order(slots.question):
            slots.model = "rules"  # the finding or the audit is named; no service has to be guessed
        elif self._claude_plans(slots) and not needs_model_for_fast_path(slots):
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

    @staticmethod
    def _first_order(question: str) -> tuple[str, str]:
        """A deploy order and what the person asked after it. The rest is offered as its own plan, never dropped."""
        text = question or ""
        if "\n" in text or deploy_order(text, names_target=True) != "start":
            return text, ""
        first, rest = split_after_order(text, names_target=True)
        return (first, "" if _NOTHING_MORE.match(rest) else rest) if rest else (text, "")

    def _claude_plans(self, slots: Slots) -> bool:
        """Claude decides every question. The only exception is an explicit order to run a Jenkins deploy, release or
        container action ("deploy X to staging", "restart Y"), which keeps the rules fast path: job matching, tags and
        never-touch checks live there. Keyword scores no longer route a question; they only help check a write."""
        if os.environ.get("DECIDE_PLANNER", "claude").lower() == "rules":
            return False
        fast = slots.intent in FAST_INTENTS and slots.intent_confidence == 100
        if slots.intent == "release" and not release_order(slots.question):
            fast = False  # "check the last production release" names a release, but it does not order one
        if os.environ.get("DECIDE_CLAUDE_FIRST", "on").lower() == "off":
            return not fast
        from app.decide.explain import asks_to_run, edits_a_file, explain_only

        if slots.intent_rule == "fix_order":
            return False  # the repair loop reads, changes one thing, checks it and plans again; one plan cannot do that
        if edits_a_file(slots.question):
            return True  # "change release_branch.sh ..." names a release, but it is not an order to run one
        return not (fast and asks_to_run(slots.question) and not explain_only(slots.question))

    def _resolve(self, state: dict[str, Any]) -> dict[str, Any]:
        context = self.contexts.get(state["chat_id"])
        slots = Slots(**state["slots"])
        pinned = state.get("pinned") or {}
        started = time.time()
        outcome = None
        planner_kind, note = "rules", ""
        # An audit order, or an order to fix what an audit found, is settled by its own words and the stored findings.
        from app.decide import audit
        from app.decide.explain import explain_only as only_explains

        audit_fix = False
        if not pinned and not only_explains(slots.question):
            found = audit.plan_fix(slots.question, state["chat_id"], self.store, self.model() is not None)
            if isinstance(found, str):
                slots.question, slots.intent_rule, audit_fix = found, "audit_fix", True
            elif found is not None:
                outcome = found
                planner_kind, note = "fast_path", found.reply or "the stored steps of the finding"
            elif audit.is_audit_order(slots.question):
                outcome = audit.audit_outcome(slots.question, self._machine_names())
                planner_kind, note = "fast_path", "an order for a security audit"
            if outcome is not None:
                slots.intent = outcome.intent
        if outcome is None and not audit_fix and not self._claude_plans(slots):
            doing("Matching the pipelines, tags and servers for this order", 30)
            outcome = Planner(slots, self.registry, self.providers, context, pinned, memory=self.store, model=self.model()).plan()
            if outcome.kind == "reply" and _DEAD_END.search(outcome.reply or "") and self.model() is not None:
                # The rules found no target or job ("could not find a service", "no job fits"). Claude answers
                # instead, with the registry and live inventory in context, so an order never ends in a dead end.
                outcome = None
            elif outcome.kind == "remediate" and slots.intent_rule == "fix_order":
                planner_kind, note = "fast_path", "an order to repair something, so the repair loop works on it"
            elif outcome.kind == "plan" or slots.intent in {"deploy", "release"}:
                # Deploys and releases keep the rules planner: tags, jobs and never-touch checks live there.
                planner_kind, note = ("fast_path", "exact ask with every target bound") if outcome.kind == "plan" else ("rules", "deploy and release choices come from the rules")
            else:
                outcome = None
        from app.decide.explain import explain_only

        explain = not audit_fix and explain_only(slots.question)
        replan: Any = None  # asks Claude for the plan again, with what the review agent objected to
        excerpts: list[dict[str, Any]] = []
        if outcome is None:
            model = self.model()
            if model is not None:
                from app.decide.claude_planner import plan_with_claude
                from app.decide.knowledge import excerpt_prompt, retrieve
                from app.decide.snapshot import build_snapshot, console_inventory

                doing("Taking a snapshot of what is running now", 14)
                snap = build_snapshot(self.providers, self.registry, context, console_inventory())
                turns = (context.get("turns") or [])[:-1]
                doing("Looking up what is known about this from earlier runs and the code", 24)
                try:
                    excerpts = retrieve(slots.question, store=self.store)
                except Exception as exc:  # stored knowledge only adds context; a question never fails on it
                    logger.info("knowledge retrieval failed error=%s", type(exc).__name__)
                if _CREATE_PIPELINE.search(slots.question or ""):
                    excerpts = _pipeline_templates(self.store, slots.question, excerpts)
                cache_key = _answer_key(slots.question, turns, self.store) if explain and not pinned else ""
                answers = self.__dict__.setdefault("_answers", {})
                cached = answers.get(cache_key) if cache_key else None
                if cached and time.time() - cached[0] < ANSWER_CACHE_SECONDS:
                    outcome, note = copy.deepcopy(cached[1]), "answered from the 10-minute answer cache"
                else:
                    fast = self.fast_model() if _simple_read(slots.question, explain) else None
                    from app.agentic.learning import lessons_for_question

                    past = lessons_for_question(self.store, slots.question, str(getattr(slots, "service", "") or ""))
                    from app.agentic.chat_learning import recall_for_question

                    chats = recall_for_question(self.store, slots.question, state.get("chat_id", ""))
                    past = "\n\n".join(part for part in (past, chats) if part)
                    outcome, note = plan_with_claude(
                        fast or model, slots.question, snap, history_messages(turns[-6:]), pinned, explain=explain,
                        excerpts=excerpt_prompt(excerpts) if excerpts else "", lessons=past,
                    )
                    if outcome is None and fast is not None:
                        # The quick model could not plan it: the full model tries before the rules answer.
                        outcome, note = plan_with_claude(
                            model, slots.question, snap, history_messages(turns[-6:]), pinned, explain=explain,
                            excerpts=excerpt_prompt(excerpts) if excerpts else "", lessons=past,
                        )

                    def replan(objections: str) -> Any:
                        return plan_with_claude(
                            model, slots.question, snap, history_messages(turns[-6:]), pinned, explain=explain,
                            excerpts=excerpt_prompt(excerpts) if excerpts else "", lessons=past, objections=objections,
                        )[0]

                    if cache_key and outcome is not None and outcome.kind == "reply":
                        answers[cache_key] = (time.time(), copy.deepcopy(outcome))
                        while len(answers) > 200:
                            answers.pop(next(iter(answers)))
                planner_kind = "claude" if outcome is not None else "rules_fallback"
            else:
                planner_kind, note = "rules_fallback", "no planning model is configured"
            if outcome is None:
                outcome = Planner(slots, self.registry, self.providers, context, pinned, memory=self.store, model=self.model()).plan()
                if (
                    self.model() is not None
                    and "did not answer" in (note or "")
                    and outcome.kind == "choice"
                    and str((outcome.choice or {}).get("kind")) == "intent"
                ):
                    # Claude was busy or down, and the rules could only guess what kind of question it is: say so, keep the
                    # question open, and offer it again with one click instead of a "which kind of question" card.
                    from app.decide.planner import Outcome

                    outcome = Outcome(
                        "reply",
                        "reply",
                        reply=f"The planning model did not answer just now ({note.split('(')[-1].rstrip(')') if '(' in note else 'no answer'}). Nothing was run.",
                    )
                    outcome.ask = {"question": "Send it again in a minute, or add any detail (the server, service or exact change).", "suggestions": [slots.question.split("\n\n")[0][:300]]}
                from app.decide.explain import edits_a_file

                if edits_a_file(slots.question) and not explain:
                    # The rules cannot change a file. They must not guess another kind of work from its words either.
                    from app.decide.planner import Outcome

                    outcome = Outcome("reply", "reply", reply=f"I could not plan this file change ({note}). Nothing was changed.")
                    outcome.ask = {"question": "Send it again in a minute, or name the server, the file and the exact change.", "suggestions": [slots.question.split("\n\n")[0][:300]]}
                if model is not None:
                    slots.model = "rules_fallback"
                if explain and (_writes_or_runs(outcome) or (model is not None and outcome.kind == "reply")):
                    # Without the model an explain-only question is never turned into a run, nor into a rules dead end.
                    from app.decide.planner import Outcome

                    outcome = Outcome("reply", "explain", reply=_offline_answer(slots.question, note, excerpts))
            elif outcome.kind == "plan" and not outcome.steps and outcome.intent in {"deploy", "release"} and never_deploys(slots.question):
                from app.decide.planner import Outcome

                # The sentence checks, stops, creates or deletes something. Whatever the model read, nothing is built.
                outcome = Outcome("reply", "reply", reply="That does not read as an order to deploy, so nothing was started.")
                outcome.ask = {"question": "What should I do: read the last build, stop a running one, or deploy?", "suggestions": []}
            elif outcome.kind == "plan" and not outcome.steps and outcome.intent in {"deploy", "release"}:
                # Claude read an order to deploy or release through Jenkins. Jobs, tags and the never-touch list come
                # from the rules planner, exactly as for a sentence that took the fast path.
                slots.intent, slots.intent_confidence = outcome.intent, 100
                ruled = Planner(slots, self.registry, self.providers, context, pinned, memory=self.store, model=self.model()).plan()
                planner_kind, note = "claude+rules", f"Claude read a Jenkins {outcome.intent}; jobs and tags come from the rules"
                outcome = ruled
            else:
                slots.intent = outcome.intent
                if outcome.kind == "remediate":
                    # A goal: what failed last in this chat is the first evidence, when it is about the same target.
                    failure = context.get("last_failure") or {}
                    named = {str(outcome.constraints.get(k) or "") for k in ("service", "machine", "job")} - {""}
                    failed = {str(failure.get(k) or "") for k in ("service", "machine", "job")} | {str((failure.get("args") or {}).get(k) or "") for k in ("service", "machine")}
                    if failure and (not named or named & failed):
                        outcome.constraints["failure"] = failure
        if explain and _writes_or_runs(outcome):
            from app.decide.planner import Outcome

            outcome = Outcome("reply", "explain", reply=_offline_answer(slots.question, "the plan contained a change", excerpts))
        if outcome.kind == "reply" and not outcome.ask and len(re.findall(r"[^\W_]{2,}", slots.question or "")) < 2:
            # "?", "hi", "help": answer, and still ask what they need so the chat does not stop there.
            outcome.ask = {"question": "What would you like me to look at? Name a service, server, release or question.", "suggestions": []}
        if outcome.kind == "reply" and not outcome.ask and _DEAD_END.search(outcome.reply or ""):
            # A rules answer that found nothing (no model to answer it) still asks for the missing detail.
            outcome.ask = _context_ask(slots, self.providers, self.registry)
        outcome, peer = self._peer_review(outcome, slots, replan if planner_kind == "claude" else None)
        if audit_fix or (outcome.intent not in {"deploy", "release"} and audit.after_audit(slots.question, state["chat_id"], self.store)):
            outcome.constraints = {**outcome.constraints, "must_approve": True}
        body = outcome.to_dict()
        body["peer_review"] = peer or {}
        body["bindings"] = outcome.bindings
        body["slots"] = slots.to_dict()
        body["planner"] = planner_kind
        body["planner_note"] = note
        body["plan_ms"] = int((time.time() - started) * 1000)
        body["explain_only"] = explain
        # "Explain X and then deploy Y": the explanation is answered here; the order is offered as its own plan.
        from app.decide.explain import split_order

        body["next_order"] = split_order((slots.question or "").split("\n\n")[0]) if explain else ""
        if not explain and outcome.intent == "deploy":
            rest = self._first_order(state["question"])[1]
            body["next_order"] = rest[:1].upper() + rest[1:]
        body["sources_used"] = [f"{c['source']} part {int(c.get('part') or 0) + 1}" for c in excerpts][:10]
        return body

    def _machine_names(self) -> list[str]:
        from app.decide.snapshot import console_inventory

        try:
            rows = (console_inventory() or {}).get("machines") or []
        except Exception:  # without the list the audit covers everything
            return []
        return [str(row.get("id")) for row in rows if row.get("id")]

    def _peer_review(self, outcome: Any, slots: Slots, replan: Any) -> tuple[Any, Optional[dict[str, Any]]]:
        """The review agent checks a plan that changes something before any person sees it. A plan Claude wrote goes back
        to it once with the objections. What is still open after that goes to the person (see _finish)."""
        from app.agentic import team
        from app.decide.ops import enrich_steps, has_writes, review_threshold

        def check(one: Any) -> Optional[dict[str, Any]]:
            if one.kind != "plan" or not has_writes(one.steps):
                return None
            one.steps = enrich_steps(one.steps)
            return team.review_plan(self.model(), slots.question, one.steps, _review_context(one, self.registry), _past(self.store, slots))

        if outcome.kind != "plan" or not has_writes(outcome.steps) or not team.plan_review_enabled() or self.model() is None:
            return outcome, None
        doing("The review agent is checking the plan", 66)
        review = check(outcome)
        if team.passed(review, 0) or replan is None:
            doing(_said(review), 74, "ok" if team.passed(review, review_threshold()) and (review or {}).get("status") == "reviewed" else "fail")
            return outcome, review
        doing("The review agent objected, so Claude plans again", 70, "fail")
        problems = "\n".join(f"- {'step ' + str(c['step']) if c.get('step') else 'the plan'}: {c['problem']}" for c in review["concerns"]) or f"- {review['summary']}"
        written = "\n".join(f"{s.get('id')}. {team.shown_step(s)[:1500]}" for s in outcome.steps)
        second = replan(f"You planned this before:\n{written}\nA review agent checked it and objected:\n{problems}\nPlan again. Fix what is right in the objections; keep what is right in your plan.")
        if second is None or (second.kind == "plan" and not second.steps):
            return outcome, review
        again = check(second)
        doing(_said(again) if again else "Claude changed its answer after the review", 76, "ok" if team.passed(again, review_threshold()) else "fail")
        return second, {**again, "replanned": True} if again else None

    # Public API ----------------------------------------------------------------

    def decide(self, chat_id: str, question: str, principal: dict[str, Any], client_turn_id: str = "") -> dict[str, Any]:
        if not chat_id or not (question or "").strip():
            raise DecisionError(400, "chat_id and question are required")
        if client_turn_id:
            found = self.store.find(DECISIONS, {"chat_id": chat_id, "client_turn_id": client_turn_id}, limit=1)
            if found:
                return found[0]
        decision_id = self.store.next_id("D")
        planned = question
        base = question
        open_ask = (self.contexts.get(chat_id) or {}).get("open_ask") or {}
        if open_ask.get("question") and _is_order(question):
            pass  # a whole order ("deploy sprouts backend") stands on its own; the open question is dropped
        elif open_ask.get("question") and _is_more_context(question):
            # The person answered our question for more context: plan the original question with what they added.
            base = open_ask["question"]
            rounds = int(open_ask.get("rounds") or 0)
            planned = f"{base}\n\nMore context from the person: {question.strip()}"
            if rounds >= MAX_ASK_ROUNDS:
                planned += "\n\nYou already asked for more context several times. Answer now with your best assumption, stated plainly; do not ask again."
        elif open_ask.get("question"):
            # A longer message while a question is open: Claude decides whether it answers that question or starts a new one.
            asked = open_ask.get("ask") or "for more context"
            planned = (
                f"{question.strip()}\n\n(Earlier in this chat you asked the person {asked!r} about their question {open_ask['question']!r}. "
                "If this message answers that, answer the earlier question using it. If it is a new question, answer it on its own.)"
            )
            base = question

        # The new message says something about the previous answer ("no, I meant ...", the same question again,
        # "thanks"): that is recorded on it, so the next similar question is planned with it.
        from app.agentic.chat_learning import observe_followup

        observe_followup(self.store, chat_id, question, by=principal.get("user_id", ""))

        def opened(ctx: dict[str, Any]) -> None:
            ChatContextStore.add_turn(ctx, "user", question)
            ctx["open_choice"] = None
            ctx["_asking_base"] = base

        self.contexts.update(chat_id, opened, owner=principal.get("user_id", ""))
        begin(chat_id, client_turn_id)
        state = {"decision_id": decision_id, "chat_id": chat_id, "question": planned, "pinned": {}, "asked": []}
        self.graph.invoke(state, config_for(decision_id))
        return self._finish(decision_id, chat_id, planned, principal, client_turn_id, created=True)

    def choose(self, chat_id: str, choice_id: str, option_id: str | list[str], principal: dict[str, Any]) -> dict[str, Any]:
        """`option_id` is one option, or several when the card allows it."""
        found = self.store.find(DECISIONS, {"chat_id": chat_id, "choice.choice_id": choice_id}, limit=1)
        if not found:
            raise DecisionError(404, "That choice is not open in this chat.")
        decision = found[0]
        if decision.get("status") != "awaiting_choice":
            raise DecisionError(409, "That choice was already answered or cancelled.")
        if principal.get("role") != "admin" and principal.get("user_id") != decision.get("requested_by"):
            raise DecisionError(403, "Only the person who asked, or an admin, can answer this choice.")
        choice = decision.get("choice") or {}
        wanted = [option_id] if isinstance(option_id, str) else list(dict.fromkeys(option_id))
        offered = {str(o.get("id")): o for o in choice.get("options") or []}
        unknown = [one for one in wanted if one not in offered]
        if unknown or not wanted:
            raise DecisionError(400, f"{', '.join(unknown)} is not one of the offered options." if unknown else "Pick at least one option.")
        if len(wanted) > 1 and not choice.get("multi"):
            raise DecisionError(400, "This question takes one option.")
        picked = [option for one, option in offered.items() if one in wanted]
        name = ", ".join(option["name"] for option in picked)
        # Only the version that won the claim resumes the graph, so two clicks never run two plans.
        if not self.store.claim(DECISIONS, decision["id"], {"status": "awaiting_choice", "choice.choice_id": choice_id}, {"status": "resuming"}):
            raise DecisionError(409, "That choice was already answered.")
        answer = {"kind": choice.get("pin") or choice.get("kind"), "name": name, "extra": _picked_extra(picked)}
        try:
            from app.decide import memory

            for option in picked:
                memory.record(self.store, str(choice.get("kind") or ""), decision.get("question", ""), option["name"], principal.get("user_id", ""))
        except Exception as exc:  # memory only ranks future choices; it never blocks this one
            logger.info("choice memory not saved error=%s", type(exc).__name__)
        from app.agentic import chat_learning

        chat_learning.add_signal(self.store, decision["id"], "choice_picked", by=principal.get("user_id", ""), note=f"{choice.get('kind')}: {name}", source="choice")
        begin(chat_id, f"choice:{choice_id}")
        self.graph.invoke(Command(resume=answer), config_for(decision["id"]))
        answered = list(decision.get("answers") or []) + [{"choice_id": choice_id, "kind": choice.get("kind"), "option": name, "by": principal.get("user_id", ""), "at": now_iso()}]
        return self._finish(decision["id"], chat_id, decision.get("question", ""), principal, decision.get("client_turn_id", ""), created=False, answers=answered, requested_by=decision.get("requested_by"))

    def hold_for_approval(self, decision_id: str) -> dict[str, Any]:
        """A deploy ordered by another agent: staging starts at once, and any other pipeline waits for an admin."""
        from app.decide.jenkins import env_of

        decision = self.get(decision_id) or {}
        outside = [s for s in decision.get("steps") or [] if s.get("job") and env_of(str(s["job"])) not in {"dev", "staging"}]
        if not outside or decision.get("requester_role") == "member" or decision.get("status") not in {"planned", "needs_review"}:
            return decision
        return self.store.put(DECISIONS, decision_id, {**_strip(decision), "requester_role": "member", "needs_approval": True})

    def cancel_choice(self, chat_id: str, choice_id: str, principal: dict[str, Any]) -> dict[str, Any]:
        found = self.store.find(DECISIONS, {"chat_id": chat_id, "choice.choice_id": choice_id}, limit=1)
        if not found:
            raise DecisionError(404, "That choice is not open in this chat.")
        decision = found[0]
        if not self.store.claim(DECISIONS, decision["id"], {"status": "awaiting_choice"}, {"status": "cancelled", "cancelled_at": now_iso()}):
            raise DecisionError(409, "That choice was already answered or cancelled.")
        try:
            from app.decide import memory

            choice = decision.get("choice") or {}
            memory.reject(self.store, str(choice.get("kind") or ""), decision.get("question", ""), [str(o.get("name") or "") for o in choice.get("options") or []], principal.get("user_id", ""))
        except Exception as exc:  # memory only ranks future choices
            logger.info("choice rejection not saved error=%s", type(exc).__name__)
        from app.agentic import chat_learning

        chat_learning.add_signal(self.store, decision["id"], "choice_rejected", by=principal.get("user_id", ""), source="choice")

        def none_of_these(ctx: dict[str, Any]) -> None:
            # "None of these": the person's next message tells us more about the same question.
            ctx["open_choice"] = None
            ctx["open_ask"] = {"decision_id": decision["id"], "question": decision.get("question", ""), "rounds": 1}

        self.contexts.update(chat_id, none_of_these)
        return self.get(decision["id"]) or decision

    def get(self, decision_id: str) -> Optional[dict[str, Any]]:
        return self.store.get(DECISIONS, decision_id)

    def feedback(self, decision_id: str, principal: dict[str, Any], rating: str, note: str = "") -> dict[str, Any]:
        """A person rated an answer. Only the person who asked, or an admin, can rate it; one vote each, the last wins.
        A thumbs down also drops cached answers, so the same question is planned again instead of repeated."""
        decision = self.get(decision_id)
        if not decision:
            raise DecisionError(404, "Unknown decision.")
        if principal.get("role") != "admin" and principal.get("user_id") != decision.get("requested_by"):
            raise DecisionError(403, "Only the person who asked, or an admin, can rate this answer.")
        from app.agentic import chat_learning

        try:
            saved = chat_learning.feedback(self.store, decision_id, rating, principal.get("user_id", ""), note)
        except ValueError as exc:
            raise DecisionError(400, str(exc))
        if (rating or "").lower() == "down":
            self.__dict__.get("_answers", {}).clear()
        row = saved or {}
        return {"ok": bool(saved), "decision_id": decision_id, "score": row.get("score", 0), "verdict": row.get("verdict", "unknown")}

    def submit_steps(self, decision_id: str, steps: list[dict[str, Any]]) -> dict[str, Any]:
        """A delegated decision's steps, written by the console's planner, checked before anything runs."""
        decision = self.get(decision_id)
        if not decision:
            raise DecisionError(404, "Unknown decision.")
        if decision.get("kind") != "delegate":
            raise DecisionError(409, "Only a delegated decision takes planned steps.")
        from app.decide.ops import enrich_steps, needs_review, plan_confidence, review_items
        from app.decide.planner import tier_of

        if decision.get("workflow") in RELEASE_WORKFLOWS:
            # Never cut a release short: the services left out would look released.
            if len(steps) > MAX_RELEASE_STEPS:
                raise DecisionError(422, f"A release plan has at most {MAX_RELEASE_STEPS} steps; this one has {len(steps)}.")
        else:
            steps = steps[:MAX_PLAN_STEPS]
        clean = []
        for index, step in enumerate(steps, start=1):
            tool = str(step.get("tool") or "")
            args = {k: str(v) for k, v in (step.get("args") or {}).items() if not str(k).startswith("_") or k in {"_unsure", "_expect"}}
            tier = tier_of(tool, args, str(step.get("job") or "")) if tool in {"aws.call", "az.call", "jenkins.delete_job"} else ("T1" if tool in WRITE_TOOLS else "T0")
            conf = max(0, min(100, int(step.get("confidence") or 100)))
            clean.append({"id": index, "tool": tool, "tier": tier, "job": str(step.get("job") or ""), "args": args, "confidence": conf})
        rejected = validate_steps(decision.get("intent", "other"), decision.get("constraints") or {}, clean)
        if rejected:
            return {"ok": False, "rejected": rejected, "plan_hash": ""}
        clean = enrich_steps(clean)
        digest = plan_hash(clean)
        confidence = plan_confidence(clean)
        review = review_items(clean) if needs_review(clean, confidence) else []
        from app.agentic import team
        from app.decide.ops import review_threshold

        # The console wrote these steps (a release, a file change): the review agent reads them before any person does.
        about = {k: v for k, v in (decision.get("constraints") or {}).items() if k not in {"steps", "allowed_tools"}}
        peer = team.review_plan(self.model(), decision.get("question", ""), clean, f"Workflow: {decision.get('workflow', '')}\nWhat was settled before the steps were written: {about}"[:6000])
        if not team.passed(peer, review_threshold()):
            review = review + team.review_rows(peer, clean, review_threshold())
            confidence = min([confidence, *(row["confidence"] for row in review)])
        status = "needs_review" if review else "planned"
        self.store.put(DECISIONS, decision_id, {**_strip(decision), "steps": clean, "plan_hash": digest, "status": status, "confidence": confidence, "review": review, "peer_review": peer or {}, "needs_approval": _needs_approval(clean, decision.get("requester_role", "member"), decision.get("constraints"))})
        return {"ok": True, "rejected": [], "plan_hash": digest, "steps": clean, "status": status, "review": review, "peer_review": peer or {}, "confidence": confidence}

    def review(self, decision_id: str, principal: dict[str, Any], action: str, note: str = "") -> dict[str, Any]:
        """The person reviewed a plan below the threshold: confirm sends it on to approval (an admin still approves)."""
        decision = self.get(decision_id)
        if not decision:
            raise DecisionError(404, "Unknown decision.")
        if principal.get("role") != "admin" and principal.get("user_id") != decision.get("requested_by"):
            raise DecisionError(403, "Only the person who asked, or an admin, can review this plan.")
        if action == "confirm":
            if not self.store.claim(DECISIONS, decision_id, {"status": "needs_review"}, {"status": "planned", "reviewed_by": principal.get("user_id", ""), "reviewed_at": now_iso(), "review_note": note[:500]}):
                current = (self.get(decision_id) or {}).get("status")
                if current == "planned" and (self.get(decision_id) or {}).get("reviewed_by"):
                    return self.get(decision_id) or {}
                raise DecisionError(409, f"The plan is {current}; it is not waiting for a review.")
            from app.agentic import chat_learning

            chat_learning.add_signal(self.store, decision_id, "review_confirmed", by=principal.get("user_id", ""), note=note, source="review")
            return self.get(decision_id) or {}
        if action == "change":
            if not self.store.claim(DECISIONS, decision_id, {"status": "needs_review"}, {"status": "cancelled", "cancelled_at": now_iso(), "review_note": note[:500]}):
                raise DecisionError(409, "The plan is not waiting for a review.")
            if note.strip() and note.strip() != "aborted":
                # "Change it: ..." says what was wrong with the plan; an abort from the run card says nothing about it.
                from app.agentic import chat_learning

                chat_learning.add_signal(self.store, decision_id, "review_changed", by=principal.get("user_id", ""), note=note, source="review")
            return self.get(decision_id) or {}
        raise DecisionError(400, "action must be confirm or change")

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
            outcome["reply"] = "I still could not tell which target you mean after several choices."
            outcome["ask"] = {"question": "Tell me the service, environment and server as they are deployed, or anything else that narrows it down.", "suggestions": []}
        requester_role = principal.get("role", "member") if created else (self.get(decision_id) or {}).get("requester_role", "member")
        steps = outcome.get("steps") or []
        ask = outcome.get("ask") if kind == "reply" else None
        status = {"plan": "planned", "choice": "awaiting_choice", "delegate": "awaiting_steps"}.get(kind, "awaiting_input" if ask else "closed")
        from app.decide.ops import needs_review, review_items, review_threshold

        review: list[dict[str, Any]] = []
        if kind == "plan" and steps and needs_review(steps, int(outcome.get("confidence", 100) or 0)):
            # Below the review threshold a change is reviewed by the person before anyone can approve it.
            status = "needs_review"
            review = review_items(steps) or [{"step": None, "tool": "", "confidence": int(outcome.get("confidence", 0) or 0), "reason": "The plan as a whole is below the review threshold."}]
        from app.agentic import team

        peer = outcome.get("peer_review") or {}
        confidence = outcome.get("confidence", 0)
        if kind == "plan" and steps and not team.passed(peer, review_threshold()):
            # The review agent still objects: the person sees why, and no admin can approve before that.
            status = "needs_review"
            review = review + team.review_rows(peer, steps, review_threshold())
            confidence = min([int(confidence or 0), *(row["confidence"] for row in review)])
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
            "confidence": confidence,
            "slots": slots,
            "resolutions": outcome.get("resolutions") or [],
            "steps": steps,
            "plan_hash": outcome.get("plan_hash", ""),
            "needs_approval": _needs_approval(steps, requester_role, outcome.get("constraints")),
            "choice": choice,
            "reply": outcome.get("reply", ""),
            "constraints": outcome.get("constraints") or {},
            "workflow": outcome.get("workflow", ""),
            "answers": answers if answers is not None else existing.get("answers") or [],
            "planner": outcome.get("planner", ""),
            "planner_note": outcome.get("planner_note", ""),
            "plan_ms": outcome.get("plan_ms", 0),
            "explain_only": outcome.get("explain_only", False),
            "sources_used": outcome.get("sources_used") or [],
            "ask": ask,
            "next_order": outcome.get("next_order", ""),
            "review": review,
            "peer_review": peer,
            "review_threshold": review_threshold(),
        }
        saved = self.store.put(DECISIONS, decision_id, doc)
        from app.agentic.chat_learning import observe_decision

        observe_decision(self.store, saved)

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
            # An open ask: the person's next short message is read as more context for this same question.
            rounds = int(((ctx.get("open_ask") or {}).get("rounds") or 0)) if (ctx.get("open_ask") or {}).get("question") == ctx.get("_asking_base") else 0
            ctx["open_ask"] = (
                {"decision_id": decision_id, "question": ctx.get("_asking_base") or question, "rounds": rounds + 1, "ask": (ask or {}).get("question", "")}
                if ask
                else None
            )
            ctx.pop("_asking_base", None)

        self.contexts.update(chat_id, mutate)
        return saved


# What the run does by itself after a deploy, so it is not a second order.
_NOTHING_MORE = re.compile(
    r"^(?:let me know|tell me|notify me|report|confirm|wait|monitor|watch|make sure|ensure|check|verify|test)\b(?!.*\b(?:logs?|metrics?|errors?|cost|disk|cpu|memory)\b)[^,;]{0,60}$", re.I
)
ANSWER_CACHE_SECONDS = float(os.environ.get("DECIDE_ANSWER_CACHE_SECONDS", "600"))
_CREATE_PIPELINE = re.compile(r"\b(create|new|add|set ?up|make)\b[\s\S]{0,40}\b(jenkins|pipeline|job)s?\b", re.I)


def _answer_key(question: str, turns: list[dict[str, Any]], store: Any) -> str:
    """Same question, same recent chat and same stored knowledge: the same answer for 10 minutes."""
    import hashlib

    try:
        from app.decide.knowledge import load_source

        version = str((load_source("knowledge_refresh", store) or {}).get("refreshed_at") or "")
    except Exception:
        version = ""
    recent = "|".join(str(t.get("text") or "")[:400] for t in turns[-4:])
    body = f"{' '.join((question or '').lower().split())}\n{recent}\n{version}"
    return hashlib.sha256(body.encode()).hexdigest()


def _simple_read(question: str, explain: bool) -> bool:
    """A short read question (is X up, show errors for Y): the quick model plans it."""
    from app.decide.claude_planner import asks_for_write

    words = (question or "").split()
    return not explain and 0 < len(words) <= 14 and "\n" not in (question or "").strip() and not asks_for_write(question)


def _pipeline_templates(store: Any, question: str, excerpts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """For "create a Jenkins pipeline": the stored pipelines that build and push an image, most similar first, ahead of the rest."""
    try:
        from app.decide.knowledge import DOCS
    except Exception:
        return excerpts
    words = {w for w in re.findall(r"[a-z0-9]{4,}", (question or "").lower())}
    scored = []
    for doc in store.find(DOCS, {"kind": "jenkins_pipeline"}, limit=5000):
        text = str(doc.get("text") or "")
        if doc.get("stale") or not text or int(doc.get("part") or 0) > 0:
            continue
        shape = sum(bool(re.search(p, text, re.I)) for p in (r"docker (build|push)", r"acr|azurecr", r"Parameter TAG", r"Pipeline script", r"deploy"))
        overlap = sum(1 for w in words if w in text.lower())
        if shape >= 2:
            scored.append((shape * 3 + overlap, doc))
    picked = [d for _, d in sorted(scored, key=lambda x: -x[0])[:3]]
    seen = {(d.get("source"), d.get("part")) for d in picked}
    return picked + [e for e in excerpts if (e.get("source"), e.get("part")) not in seen][:7]


def _said(review: Optional[dict[str, Any]]) -> str:
    if (review or {}).get("status") != "reviewed":
        return "The review agent did not answer"
    return {"approve": "The review agent agrees with the plan", "revise": "The review agent wants a change", "reject": "The review agent does not agree with this plan"}[review["verdict"]]


def _past(store: Any, slots: Slots) -> str:
    from app.agentic.learning import lessons_for_question

    try:
        return lessons_for_question(store, slots.question, str(slots.service or ""))
    except Exception as exc:  # lessons only inform the review
        logger.info("lessons for the review could not be read error=%s", type(exc).__name__)
        return ""


def _review_context(outcome: Any, registry: ServiceRegistry) -> str:
    """How each target was chosen, and what the registry says about the services in the plan."""
    import json

    chosen = [{"kind": r.kind, "chosen": r.chosen.name if r.chosen else "", "sure": r.confidence, "rule": r.rule, "why": r.chosen.why if r.chosen else r.reason} for r in outcome.resolutions]
    named = {str((s.get("args") or {}).get("service") or "") for s in outcome.steps}
    services = {n: {"prod_jobs": svc.prod_deploy_jobs, "staging_job": svc.staging_deploy_job, "acr_repo": svc.acr_repo, "containers": svc.containers} for n, svc in registry.services.items() if n in named}
    return json.dumps({"targets": chosen, "registry": services}, default=str)[:12000]


def _writes_or_runs(outcome: Any) -> bool:
    """A plan step that changes something, or a release/deploy workflow handed to the console."""
    if outcome is None:
        return False
    if outcome.kind == "delegate" and outcome.workflow not in {"reply", "question", ""}:
        return True
    return any(step.get("tier", "T0") != "T0" for step in (outcome.steps or []))


def _offline_answer(question: str, why: str, excerpts: list[dict[str, Any]]) -> str:
    lines = [f"Nothing was run: you asked for an explanation, and {why or 'the planning model did not answer'}."]
    if excerpts:
        lines.append("These are the stored code and pipeline sections that match your question:")
        lines += [f"- {c['title']} (part {int(c.get('part') or 0) + 1})" for c in excerpts[:6]]
    lines.append("Ask again in a moment for the full explanation.")
    return "\n".join(lines)


def _picked_extra(picked: list[dict[str, Any]]) -> dict[str, Any]:
    """What the planner needs from the picked options. Several picks are joined: every job, container and owner."""
    if len(picked) == 1:
        return dict(picked[0].get("extra") or {})
    extra: dict[str, Any] = {"picked": [option["name"] for option in picked], "services": {}}
    for option in picked:
        own = option.get("extra") or {}
        for key in ("jobs", "targets"):
            extra[key] = list(dict.fromkeys([*extra.get(key, []), *(own.get(key) or [option["name"]])]))
        extra["services"].update(own.get("services") or {})
    return extra


def _strip(doc: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in (doc or {}).items() if k not in {"_id", "version", "created_at", "updated_at"}}


def _needs_approval(steps: list[dict[str, Any]], role: str, constraints: Optional[dict[str, Any]] = None) -> bool:
    """The approval rule, the same one the run gate enforces: every write waits for an admin's approval, also an
    admin's own, unless DECIDE_ADMIN_WRITES_NEED_APPROVAL=off (then an admin's writes run at once). The decision used
    to say "no approval needed" for an admin while the gate still held the run for approval."""
    from app.decide.gates import admin_writes_need_approval

    writes = any(step.get("tier", "T0") != "T0" for step in steps)
    return writes and (role != "admin" or admin_writes_need_approval() or bool((constraints or {}).get("must_approve")))


_service: Optional[DecisionService] = None


def get_service() -> DecisionService:
    global _service
    if _service is None:
        _service = DecisionService()
    return _service


def set_service(service: Optional[DecisionService]) -> None:
    global _service
    _service = service


def _context_ask(slots, providers, registry) -> dict:
    """The question put back when nothing matched: which service, with the closest real names to click."""
    import difflib

    names: list[str] = []
    try:
        names = [s.get("name") for s in (providers.live_services() or []) if s.get("name")]
    except Exception:  # the ask still goes out without live names
        names = []
    names += list(getattr(registry, "services", {}) or {})
    names = list(dict.fromkeys(names))
    words = [w for w in re.findall(r"[a-z0-9][a-z0-9_-]{2,}", (slots.question or "").lower())]
    close: list[str] = []
    for w in words:
        close += difflib.get_close_matches(w, names, n=3, cutoff=0.6)
    close = list(dict.fromkeys(close))[:4]  # only names that look like what was typed; none is better than unrelated ones
    if slots.intent == "deploy":
        return {"question": "Which pipeline do you mean? Name the service as Jenkins spells it, and the environment.", "suggestions": []}
    return {
        "question": "Which service, container or server do you mean? Add the name as it is deployed, or any detail you have (environment, time, error).",
        "suggestions": close,
    }


def _is_order(text: str) -> bool:
    """A complete order with its own target. Joined to the open question, its words would be read together with the old ones."""
    from app.decide.audit import fix_target, is_audit_order
    from app.decide.names import name_words

    if fix_target(text) or is_audit_order(text):
        return True
    if deploy_order(text, names_target=True) or release_order(text):
        return bool(name_words(text)) or deploy_order(text, names_target=True) == "stop"
    return container_order(text) and len((text or "").split()) >= 2


def _is_more_context(text: str) -> bool:
    """A short answer (a name, a host, a time) adds to the open question; a full new question starts fresh."""
    words = (text or "").split()
    if not words:
        return False
    if len(words) <= 3:
        return True
    return not re.match(r"^\s*(what|why|how|which|who|when|where|is|are|can|could|show|list|deploy|release|restart|explain)\b", text, re.I)

