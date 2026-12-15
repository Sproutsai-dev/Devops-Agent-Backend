"""Provider detection from the credential shape (D22, section 12.1)."""

from __future__ import annotations

from dataclasses import dataclass

HINTS = (
    ("sk-ant-", "anthropic"),
    ("sk-", "openai"),
    ("xai-", "xai"),
    ("AIza", "gemini"),
)


@dataclass
class Detection:
    provider: str
    adapter: str
    needs: list[str]
    hint_only: bool


def detect_provider(key: str, base_url: str = "") -> Detection:
    """Prefix is a hint only. A cheap list-models call confirms in the gateway."""
    key = (key or "").strip()
    if base_url and "openai" not in (base_url or "").lower() and not any(key.startswith(p) for p, _ in HINTS):
        return Detection("openai_compatible", "openai_compatible", ["base_url"], False)
    for prefix, provider in HINTS:
        if key.startswith(prefix):
            adapter = {
                "anthropic": "anthropic",
                "openai": "openai",
                "xai": "xai",
                "gemini": "gemini",
            }[provider]
            return Detection(provider, adapter, [], True)
    if key.lower().startswith("bedrock") or "bedrock" in key.lower():
        return Detection("bedrock", "bedrock", ["region"], True)
    if base_url:
        return Detection("openai_compatible", "openai_compatible", ["base_url"], False)
    return Detection("unknown", "openai_compatible", ["provider", "base_url"], True)
