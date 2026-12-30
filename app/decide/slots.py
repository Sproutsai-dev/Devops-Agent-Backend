"""Slot extraction: what the question asks for, in a fixed shape.

Code reads the obvious words first (intent, environment, tag, service). Claude, through
LangChain structured output, may fill a slot code left empty, using the chat's recent turns.
It never names a job, a datasource, or a resource group, and it cannot overrule a slot code
already filled: a disagreement only lowers confidence.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from app.registry.schema import Service, ServiceRegistry

logger = logging.getLogger(__name__)

Intent = Literal["deploy", "release", "logs", "metrics", "azure", "health", "jenkins_read", "ssh", "containers", "cost", "cost_review", "security", "edge", "remediate", "reply", "other"]
Env = Literal["dev", "staging", "prod", "cp_prod", "preprod", "none"]

_QUESTION_START = re.compile(r"^\s*(what|which|where|why|how|who|when|show|list|tell|can you tell|do you know)\b")
_NEGATED_DEPLOY = re.compile(r"\b(do not|don't|dont|without|never)\b[\s\S]{0,40}\b(deploy|build|start|release)\b")
_DEPLOY = re.compile(r"\b(deploy|deploying|redeploy|re-deploy|rollout|roll out)\b")
_RELEASE = re.compile(r"\b(patch release|full release|gold|full production release|production release|rollback|roll back|cherry[- ]pick)\b")
_REMEDIATE = re.compile(r"\b(fix|resolve|repair|remediate)\b")
_LOGS = re.compile(r"\b(logs?|log lines|stack ?traces?|loki)\b")
_METRICS = re.compile(r"\b(metrics?|cpu|memory|latency|throughput|prometheus|requests per)\b")
_ERRORS = re.compile(r"\b(errors?|exceptions?|failed|failures?|5\d\d|fatal|panic)\b")
_AZURE = re.compile(r"\b(azure|resource groups?)\b")
_TAG4 = re.compile(r"\b(\d+\.\d+\.\d+\.\d+)\b")
_RELEASE3 = re.compile(r"\b(\d+\.\d+\.\d+)\b")
_REFERS_JOB = re.compile(r"\b(it|that job|that pipeline|same job|same pipeline|this job|this pipeline|again|redeploy|re-deploy)\b")
_REFERS_TAG = re.compile(r"\b(same|that|previous|last) tag\b|\bagain\b")
_REFERS_SERVICE = re.compile(r"\b(it|that service|same service|this service|again)\b")


def user_sentence(text: str) -> str:
    """The person's words. Text after 'Attached file:' is context, never a parameter."""
    cut = (text or "").find("\nAttached file:")
    return (text if cut == -1 else text[:cut]).strip()


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[-_/]+", " ", (text or "").lower())).strip()


def compact(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def service_labels(service: Service) -> list[str]:
    labels = [service.name, *service.aliases]
    if service.acr_repo:
        labels.append(service.acr_repo)
    return [label for label in labels if label and len(label.strip()) >= 3]


def match_services(text: str, registry: ServiceRegistry) -> list[tuple[Service, int]]:
    """Services the sentence names, by whole words. Longest label wins; equal lengths are all kept."""
    norm = f" {_norm(text)} "
    hits: dict[str, tuple[Service, int]] = {}
    for service in registry.services.values():
        for label in service_labels(service):
            needle = _norm(label)
            if not needle:
                continue
            # "agenticanalytics" is "agentic analytics" written as one word.
            words = r"\s?".join(re.escape(word) for word in needle.split())
            if re.search(rf"(?<![a-z0-9]){words}(?![a-z0-9])", norm):
                length = len(needle)
                if service.name not in hits or hits[service.name][1] < length:
                    hits[service.name] = (service, length)
    if not hits:
        return []
    ranked = sorted(hits.values(), key=lambda item: item[1], reverse=True)
    best = ranked[0][1]
    # A shorter label inside a longer one ("backend" inside "gtm backend") is the same words, not a second service.
    top = [item for item in ranked if item[1] == best]
    return top


def match_live(text: str, live: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """The running service the sentence names by whole words (qwen36-prod, dcgm-exporter). Longest name wins."""
    norm = f" {_norm(text)} "
    best: Optional[dict[str, Any]] = None
    for row in live or []:
        name = str(row.get("name") or "")
        needle = _norm(name)
        if len(needle) < 3:
            continue
        if re.search(rf"(?<![a-z0-9]){re.escape(needle)}(?![a-z0-9])", norm):
            if best is None or len(name) > len(str(best.get("name") or "")):
                best = row
    return best


def names_longer_live(text: str, service: Service, row: Optional[dict[str, Any]]) -> bool:
    """True when the registry label is only a part of a running container's full name in the sentence.

    "enrichment" (sprouts-enrichment) inside profile-enrichment-agent-consumer-1 names the container, not the registry service.
    """
    name = str((row or {}).get("name") or "")
    if not name or name in {service.name, service.logs.container, *service.containers}:
        return False
    full = _norm(name)
    norm = _norm(text)
    whole = [_norm(label) for label in service_labels(service)]
    # Outside the container's name the sentence must not name the service as well.
    rest = f" {re.sub(rf'(?<![a-z0-9]){re.escape(full)}(?![a-z0-9])', ' ', norm)} "
    inside = any(re.search(rf"(?<![a-z0-9]){re.escape(label)}(?![a-z0-9])", full) and label != full for label in whole)
    outside = any(re.search(rf"(?<![a-z0-9]){re.escape(label)}(?![a-z0-9])", rest) for label in whole)
    return inside and not outside


def named_in(question: str, service: Service) -> bool:
    """True when the sentence carries one of the service's own words: the model may not invent a service."""
    words = set(re.findall(r"[a-z0-9]+", (question or "").lower()))
    qc = compact(question)
    for label in service_labels(service):
        if len(compact(label)) >= 4 and compact(label) in qc:
            return True
        if any(len(part) >= 5 and part in words for part in re.findall(r"[a-z0-9]+", label.lower())):
            return True
    return False


@dataclass
class Slots:
    question: str
    intent: str = "other"
    env: str = "none"
    service: str = ""
    service_candidates: list[str] = field(default_factory=list)
    tag: str = ""
    release: str = ""
    job_mention: str = ""
    wants_errors: bool = False
    refers_job: bool = False
    refers_tag: bool = False
    refers_service: bool = False
    is_question: bool = False
    disagreement: list[str] = field(default_factory=list)
    model: str = ""
    intents: list[str] = field(default_factory=list)
    intent_confidence: int = 100
    intent_rule: str = ""
    intent_candidates: list[dict[str, Any]] = field(default_factory=list)
    # A running service the question names that is not in services.yaml (a Prometheus container).
    live_service: str = ""
    live_hosts: list[str] = field(default_factory=list)
    live_logs: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# "candidate platform" and its common misspellings (candiadte platfrom), or the short form CP.
CANDIDATE_PLATFORM_WORDS = re.compile(r"\bcp\b|\bcand[a-z]{3,8}[ _-]*plat[a-z]{2,6}\b", re.I)
_SOFTWARE_STACK = re.compile(r"\bsoftware[ _-]*stack\b", re.I)


def asks_candidate_platform(text: str) -> bool:
    return bool(CANDIDATE_PLATFORM_WORDS.search(text or ""))


def asks_software_stack(text: str) -> bool:
    return bool(_SOFTWARE_STACK.search(text or ""))


def detect_env(text: str) -> str:
    low = text.lower()
    if re.search(r"\bpre-?prod\b", low):
        return "preprod"
    cp = asks_candidate_platform(low)
    prod = bool(re.search(r"\bprod(uction)?\b", low)) or "cp-prod" in low
    if cp and prod:
        return "cp_prod"
    if prod:
        return "prod"
    if re.search(r"\b(staging|stage)\b", low) or "cp-staging" in low:
        return "staging"
    if re.search(r"\b(dev|development)\b", low):
        return "dev"
    return "none"


def extract_rules(question: str, registry: ServiceRegistry, jobs: Optional[list[str]] = None) -> Slots:
    """Slots from the words alone. Deterministic and the source of truth for every slot it fills."""
    sentence = user_sentence(question)
    low = sentence.lower()
    slots = Slots(question=sentence)
    slots.is_question = bool(_QUESTION_START.search(low))
    slots.env = detect_env(low)
    tag = _TAG4.search(sentence)
    if tag:
        slots.tag = tag.group(1)
    else:
        release = _RELEASE3.search(sentence)
        if release:
            slots.release = release.group(1)
    slots.wants_errors = bool(_ERRORS.search(low))
    slots.refers_job = bool(_REFERS_JOB.search(low))
    slots.refers_tag = bool(_REFERS_TAG.search(low)) and not slots.tag
    slots.refers_service = bool(_REFERS_SERVICE.search(low))

    hits = match_services(sentence, registry)
    if len(hits) == 1:
        slots.service = hits[0][0].name
    elif len(hits) > 1:
        slots.service_candidates = sorted(item[0].name for item in hits)

    from app.decide.pipelines import typed_job

    slots.job_mention = typed_job(sentence, jobs or [])

    from app.decide.intents import decide_intent
    from app.decide.orders import deploy_order, fix_order
    from app.decide.explain import edits_a_file, explain_only

    decided = decide_intent(sentence, names_target=bool(slots.service or slots.service_candidates))
    slots.intent = decided.intent
    slots.intents = decided.intents
    slots.intent_confidence = decided.confidence
    slots.intent_rule = decided.rule
    slots.intent_candidates = [{"intent": item.intent, "score": item.score} for item in decided.candidates[:4]]
    # Naming a job and asking to run or build it is a deploy even without the word deploy.
    if slots.intent == "other" and slots.job_mention and deploy_order(f"{sentence} job", True) == "start":
        slots.intent, slots.intents, slots.intent_confidence, slots.intent_rule = "deploy", ["deploy"], 100, "job_named"
    elif fix_order(sentence) and not edits_a_file(sentence) and not explain_only(sentence):
        slots.intent, slots.intents, slots.intent_confidence, slots.intent_rule = "remediate", ["remediate"], 100, "fix_order"
    return slots


class SlotModel(BaseModel):
    """What Claude may fill. Enumerated fields only; no job, datasource, or group names."""

    intent: Intent = Field(description="What the person wants: deploy, release (patch/gold/full/rollback), logs, metrics, azure, health, jenkins_read (a build's console or failure), ssh (a command or reading on a server), containers (start, stop, restart), remediate (fix a problem), reply (explain without tools), or other.")
    env: Env = Field(description="Environment the person named or clearly meant from the chat. none when not stated.")
    service: str = Field(default="", description="Exact service name from the allowed list, or empty.")
    tag: str = Field(default="", description="A four-part image tag such as 0.01.28.06 only if the person wrote it in this sentence.")
    refers_to_previous_job: bool = Field(default=False, description="True when the sentence points at the job used earlier in the chat (it, again, that pipeline).")
    refers_to_previous_tag: bool = Field(default=False, description="True when the sentence asks for the same tag as before.")


def make_chat_model(model_name: str = ""):
    """LangChain chat model for slot extraction and diagnosis. None when no model is configured."""
    if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("DECIDE_LLM", "on").lower() == "off":
        return None
    if not (os.environ.get("AWS_BEARER_TOKEN_BEDROCK") or os.environ.get("AWS_ACCESS_KEY_ID")):
        return None
    try:
        from langchain_aws import ChatBedrockConverse

        return ChatBedrockConverse(
            model=model_name or os.environ.get("LLM_BEDROCK_MODEL") or "global.anthropic.claude-opus-4-6-v1",
            region_name=os.environ.get("LLM_BEDROCK_REGION") or "ap-southeast-2",
            temperature=0,
            # Answers are written by this model too (explain a flow, theory), so it needs room for a full reply.
            max_tokens=int(os.environ.get("DECIDE_MAX_TOKENS", "8192")),
        )
    except Exception as exc:  # pragma: no cover - depends on installed provider packages
        logger.info("slot model unavailable error=%s", type(exc).__name__)
        return None


def system_message(model: Any, *parts: str):
    """The instructions as one system message, the most stable part first.

    On Bedrock each part but the last ends with a cache point: a next question, or a corrected draft, within five
    minutes reads the unchanged start from Bedrock's cache, which is faster and costs a tenth. Any other model gets
    plain text. DECIDE_PROMPT_CACHE=off turns it off."""
    from langchain_core.messages import SystemMessage

    if type(model).__name__ != "ChatBedrockConverse" or os.environ.get("DECIDE_PROMPT_CACHE", "on").lower() == "off":
        return SystemMessage(content="".join(parts))
    content: list[Any] = []
    for i, part in enumerate(parts):
        if part:
            content.append({"type": "text", "text": part})
            if i < len(parts) - 1:
                content.append({"cachePoint": {"type": "default"}})
    return SystemMessage(content=content)


def history_messages(turns: list[dict[str, Any]]):
    """The chat's last turns as LangChain messages."""
    from langchain_core.messages import AIMessage, HumanMessage

    out = []
    for turn in turns or []:
        text = str(turn.get("text") or "")[:2000]
        if not text:
            continue
        out.append(AIMessage(content=text) if turn.get("role") == "assistant" else HumanMessage(content=text))
    return out


MODEL_TIMEOUT = float(os.environ.get("DECIDE_MODEL_TIMEOUT", "8"))
_REFERS = re.compile(r"\b(it|its|that|this|those|them|same|again|previous|last one|above|earlier)\b", re.I)
_NO_SERVICE_NEEDED = {"azure", "cost", "cost_review", "security", "jenkins_read", "ssh", "containers", "edge", "reply", "remediate"}
_pool = None


def needs_model(slots: Slots, context: Optional[dict[str, Any]] = None) -> bool:
    """False when the words alone settled the question, so the model call (seconds of latency) is skipped.

    The model is still asked when the intent is unclear, when the question points back at earlier turns,
    or when a service is needed and none was named."""
    if os.environ.get("DECIDE_MODEL_ALWAYS", "").lower() in {"1", "on", "true"}:
        return True
    if slots.intent == "other" or slots.intent_confidence < 100 or len(slots.intents) > 1:
        return True
    if slots.refers_job or slots.refers_tag or slots.refers_service or _REFERS.search(slots.question or ""):
        return True
    if slots.intent not in _NO_SERVICE_NEEDED and not (slots.service or slots.service_candidates or slots.live_service):
        return True
    return False


def extract_with_model(
    model,
    slots: Slots,
    registry: ServiceRegistry,
    turns: list[dict[str, Any]],
    bindings: dict[str, Any],
    timeout: Optional[float] = None,
    live_names: Optional[list[str]] = None,
) -> Slots:
    """Let Claude fill empty slots. Code-filled slots stay; a conflict is recorded.

    With a timeout, a slow model is abandoned and the code-filled slots are used, so a question never
    waits more than `timeout` seconds on the model."""
    if model is None:
        return slots
    from langchain_core.messages import HumanMessage, SystemMessage

    bound = {k: (v or {}).get("value") for k, v in (bindings or {}).items() if v}
    system = SystemMessage(
        content=(
            "You read one DevOps chat question and fill a fixed form. Use only the allowed service names. "
            "Never invent a tag. Use the earlier turns to resolve words such as it, again, and same tag. "
            "Leave service empty unless the person names it or clearly refers to the one bound in this chat; never pick a default. "
            f"Allowed services: {', '.join(sorted(registry.services))}. "
            + (f"Also running now (Prometheus containers): {', '.join(sorted(live_names)[:200])}. " if live_names else "")
            + f"Bound in this chat: {bound or 'nothing'}."
        )
    )
    try:
        structured = model.with_structured_output(SlotModel)
        messages = [system, *history_messages(turns), HumanMessage(content=slots.question)]
        if timeout:
            global _pool
            if _pool is None:
                from concurrent.futures import ThreadPoolExecutor

                _pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="slot-model")
            result: SlotModel = _pool.submit(structured.invoke, messages).result(timeout=timeout)
        else:
            result = structured.invoke(messages)
    except Exception as exc:
        logger.info("slot extraction by model failed error=%s", type(exc).__name__)
        return slots
    slots.model = getattr(model, "model_id", "") or getattr(model, "model", "") or "model"
    if slots.intent == "other" and result.intent != "other":
        from app.decide.intents import WRITE_INTENTS

        slots.intent = result.intent
        slots.intents = [result.intent]
        # The model alone may pick a read. A write it suggests is asked, never run.
        slots.intent_confidence = 70 if result.intent in WRITE_INTENTS else 100
        slots.intent_rule = "model_write_asks" if result.intent in WRITE_INTENTS else "model_read"
    elif result.intent not in {slots.intent, "other"}:
        slots.disagreement.append(f"intent: words say {slots.intent}, model says {result.intent}")
    if slots.env == "none" and result.env != "none":
        slots.env = result.env
    elif result.env not in {slots.env, "none"}:
        slots.disagreement.append(f"env: words say {slots.env}, model says {result.env}")
    named = not slots.service and not slots.service_candidates and not slots.live_service
    if named and result.service in registry.services:
        # Only a service the sentence carries, or the one this chat is about. Never a default.
        if named_in(slots.question, registry.services[result.service]) or (slots.refers_service and bound.get("service") == result.service):
            slots.service = result.service
        else:
            slots.disagreement.append(f"service: model suggested {result.service}, which the question does not name")
    elif result.service and slots.service and result.service != slots.service:
        slots.disagreement.append(f"service: words say {slots.service}, model says {result.service}")
    # A tag only counts when it is in the person's own sentence.
    if not slots.tag and result.tag and result.tag in slots.question:
        slots.tag = result.tag
    slots.refers_job = slots.refers_job or result.refers_to_previous_job
    slots.refers_tag = (slots.refers_tag or result.refers_to_previous_tag) and not slots.tag
    return slots
