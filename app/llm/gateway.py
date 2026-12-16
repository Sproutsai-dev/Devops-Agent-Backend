"""Provider-independent LLM gateway. One internal generate() (section 12).

Qwen details arrive later (D38). Until then: hosted model + openai_compatible adapter.
The agent never calls a vendor SDK directly.
"""

from __future__ import annotations

import json
import os
from typing import Any, AsyncIterator

import httpx

from app.llm.detect import detect_provider
from app.store.masking import mask_obj


class LLMGateway:
    def __init__(self, vault=None) -> None:
        self.vault = vault
        self.mode = os.environ.get("LLM_MODE", "hosted")
        self.hosted_base_secret = "hosted-llm-base-url"
        self.hosted_model_secret = "hosted-llm-model"
        self.settings: dict[str, Any] = {
            "provider": "openai_compatible",
            "base_url": "",
            "mode": self.mode,
            "models": {"router": "hosted-small", "planner": "hosted", "investigator": "hosted", "writer": "hosted"},
        }

    def configure(self, key: str, base_url: str = "", region: str = "") -> dict[str, Any]:
        detection = detect_provider(key, base_url)
        self.settings.update(
            {
                "provider": detection.provider,
                "adapter": detection.adapter,
                "base_url": base_url,
                "region": region,
                "needs": detection.needs,
            }
        )
        return {k: v for k, v in self.settings.items() if k != "key"}

    async def generate(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        schema: dict[str, Any] | None = None,
        stream: bool = False,
        role: str = "planner",
        api_key: str | None = None,
        base_url: str | None = None,
    ) -> dict[str, Any]:
        """Internal call. Messages must already be masked."""
        safe_messages = mask_obj(messages)
        url = (base_url or self.settings.get("base_url") or "").rstrip("/")
        key = api_key
        model = self.settings.get("models", {}).get(role, "hosted")
        bedrock_token = os.environ.get("AWS_BEARER_TOKEN_BEDROCK") or ""
        bedrock_model = os.environ.get("LLM_BEDROCK_MODEL") or "global.anthropic.claude-opus-4-6-v1"
        bedrock_region = os.environ.get("LLM_BEDROCK_REGION") or "ap-southeast-2"
        # Tests keep the deterministic router. A live call tries Opus, then the hosted model if the token is missing or rejected.
        if bedrock_token and not os.environ.get("PYTEST_CURRENT_TEST"):
            from urllib.parse import quote

            invoke = f"https://bedrock-runtime.{bedrock_region}.amazonaws.com/model/{quote(bedrock_model, safe='')}/invoke"
            payload = {
                "anthropic_version": "bedrock-2023-05-31",
                "max_tokens": 1024,
                "temperature": 0,
                "messages": safe_messages,
            }
            try:
                async with httpx.AsyncClient(timeout=45) as client:
                    resp = await client.post(
                        invoke,
                        headers={"content-type": "application/json", "authorization": f"Bearer {bedrock_token}"},
                        json=payload,
                    )
                if resp.status_code < 400:
                    data = resp.json()
                    content = "".join(block.get("text") or "" for block in data.get("content") or [])
                    if content:
                        return {"content": content, "usage": data.get("usage") or {}, "model": bedrock_model, "provider": "bedrock"}
            except Exception:
                # The hosted model below answers when Bedrock cannot.
                pass
        if self.mode == "hosted":
            # Hosted gateway: URL + model only. Never send a bearer token.
            key = None
            url = os.environ.get("LLM_HOSTED_BASE_URL") or os.environ.get("LLM_HOSTED_CHAT_URL") or url
            model = os.environ.get("LLM_HOSTED_MODEL") or model
            if self.vault:
                url = url or self.vault.get(self.hosted_base_secret, "LLM_HOSTED_BASE_URL") or ""
                model = os.environ.get("LLM_HOSTED_MODEL") or self.vault.get(self.hosted_model_secret, "LLM_HOSTED_MODEL") or model
        if not url:
            # Tests and MOCK_CONNECTORS keep a deterministic router. Production fails closed.
            mock = os.environ.get("MOCK_CONNECTORS", "").lower() in {"1", "true", "yes"}
            if mock or os.environ.get("PYTEST_CURRENT_TEST"):
                return self._heuristic(safe_messages, schema)
            raise RuntimeError("Hosted LLM endpoint is not configured. Set LLM_HOSTED_BASE_URL.")

        payload: dict[str, Any] = {
            "model": model,
            "messages": safe_messages,
        }
        if tools:
            payload["tools"] = tools
        headers = {"content-type": "application/json", "user-agent": "sprouts-ops-console"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        chat = url if url.endswith("/chat/completions") else f"{url.rstrip('/')}/chat/completions"
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                chat,
                headers=headers,
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
        content = data["choices"][0]["message"].get("content") or "{}"
        if schema:
            try:
                parsed = json.loads(content)
            except json.JSONDecodeError:
                parsed = self._heuristic(safe_messages, schema)
            return {"content": parsed, "raw": content, "usage": data.get("usage") or {}}
        return {"content": content, "usage": data.get("usage") or {}}

    def _heuristic(self, messages: list[dict[str, Any]], schema: dict | None) -> dict[str, Any]:
        text = " ".join(m.get("content", "") for m in messages if isinstance(m.get("content"), str))
        return {"content": route_prompt(text), "usage": {"prompt_tokens": 0, "completion_tokens": 0}, "mocked": True}


def _wants_another_consumer(prompt: str) -> bool:
    """A second container, not a patch release that happens to mention a consumer."""
    if "consumer" not in prompt and "container" not in prompt:
        return False
    return any(word in prompt for word in ("another", "second", "spin", "clone")) or any(
        phrase in prompt for phrase in ("new consumer", "create consumer", "create container", "add a consumer")
    )


def _is_question(prompt: str) -> bool:
    return any(word in prompt for word in ("what ", "which ", "where ", "who ", "when ", "provide "))


def _explicit_ssh(prompt: str) -> bool:
    return any(phrase in prompt for phrase in ("ssh", "sign in to", "connect to")) and any(
        word in prompt for word in ("server", "vm", "machine", "host", "dgx", "windows")
    )


def _ambiguous_server(prompt: str) -> bool:
    """'production server' with no app, database, DGX, or Windows name."""
    if not any(phrase in prompt for phrase in ("production server", "prod server")):
        return False
    return not any(word in prompt for word in ("app", "application", "database", " db", "dgx", "windows", "elastic"))


def route_prompt(prompt: str) -> dict[str, Any]:
    """Small-model stand-in: typed intent from rules plus keywords (section 8.1)."""
    p = prompt.lower()
    entities: dict[str, Any] = {}
    missing: list[str] = []
    mode = "investigation"
    agent = "operations"
    workflow = None

    if "cost" in p or "pdf" in p and "november" in p:
        mode, agent, workflow = "report", "operations", "cost_report"
    elif _wants_another_consumer(p):
        mode, agent, workflow = "operation", "operations", "consumer_create"
    elif _explicit_ssh(p):
        # A server name is a target. It is not a release and not an investigation.
        mode, agent, workflow = "EXPLICIT_OPERATION", "operations", "clarify" if _ambiguous_server(p) else "ssh"
    elif "why" in p or "slow" in p or "investigate" in p or "root cause" in p or "errors for" in p:
        mode, agent, workflow = "investigation", "operations", "investigate"
    elif "rollback" in p:
        mode, agent, workflow = "workflow", "release", "rollback"
    elif "cherry-pick" in p or "cherry pick" in p:
        mode, agent, workflow = "workflow", "release", "cherry_pick"
    elif "create patch" in p or "pipeline" in p:
        mode, agent, workflow = "workflow", "release", "pipeline_create"
    elif "patch" in p and not _is_question(p):
        mode, agent, workflow = "workflow", "release", "patch_release"
    elif "candidate" in p or "frauddetection-cv" in p or "frauddetection cv" in p:
        mode, agent, workflow = "workflow", "release", "candidate_platform"
    elif "staging" in p:
        mode, agent, workflow = "workflow", "release", "staging"
    elif "gtm" in p:
        mode, agent, workflow = "workflow", "release", "individual_prod_deploy"
    elif "full production" in p or "production release" in p or "0.01.29" in p:
        mode, agent, workflow = "workflow", "release", "full_production_release"
    elif "full release" in p or "gold" in p:
        mode, agent, workflow = "workflow", "release", "single_service_release"
    elif "delete old images" in p or "cleanup" in p:
        mode, agent, workflow = "operation", "operations", "acr_cleanup"
    elif "restart" in p or "stop the" in p:
        mode, agent, workflow = "operation", "operations", "vm_change"

    return {
        "mode": mode,
        "agent": agent,
        "workflow": workflow,
        "entities": entities,
        "missing": missing,
        "prompt": prompt,
    }
