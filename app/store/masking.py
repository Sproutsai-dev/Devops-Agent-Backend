"""Masking filter (D15, D32, section 15).

Every string stored, shown, or sent to a model goes through mask_text first.
Config backups that must keep original Jenkins XML are stored encrypted separately.
"""

from __future__ import annotations

import re

MASK_PLACEHOLDER = "••••"

# Tokens, keys, passwords, webhook URLs, and key=/token= query parameters.
_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token|authorization|bearer)\s*[:=]\s*['\"]?([^\s'\"&,;]+)"),
    re.compile(r"(?i)(sk-ant-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9]{16,}|xai-[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{8,})"),
    re.compile(r"(?i)(ghp_|gho_|github_pat_)[A-Za-z0-9_]{8,}"),
    re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(https?://hooks\.googleusercontent\.com/[^\s'\"]+|https://chat\.googleapis\.com/v1/spaces/[^\s'\"]+)"),
    re.compile(r"(?i)([?&](?:key|token|password|secret|sig|signature)=)([^&\s'\"#]+)"),
    re.compile(r"(?i)(AKIA[0-9A-Z]{16})"),
    re.compile(r"(?i)(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
]


def mask_text(value: str | None) -> str:
    """Return a copy with secrets replaced. Empty input stays empty."""
    if not value:
        return value or ""
    masked = value
    for pattern in _PATTERNS:
        def _sub(match: re.Match[str]) -> str:
            if match.lastindex and match.lastindex >= 2:
                return f"{match.group(1)}{MASK_PLACEHOLDER}"
            return MASK_PLACEHOLDER

        masked = pattern.sub(_sub, masked)
    return masked


def mask_obj(data):
    """Recursively mask strings in dicts/lists before storage or LLM use.

    content_b64 is a stored PDF or DOCX. Masking that string would break the file.
    """
    if isinstance(data, str):
        return mask_text(data)
    if isinstance(data, dict):
        return {k: (v if k == "content_b64" else mask_obj(v)) for k, v in data.items()}
    if isinstance(data, list):
        return [mask_obj(v) for v in data]
    return data
