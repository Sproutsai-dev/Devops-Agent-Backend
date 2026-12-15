"""Pytest always uses fixture connectors so AT-1–AT-16 never touch production."""

import os

os.environ["MOCK_CONNECTORS"] = "true"
os.environ["SHADOW_MODE"] = "true"
os.environ.setdefault("LLM_MODE", "hosted")

from app.config import get_settings

get_settings.cache_clear()
