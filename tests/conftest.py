"""Pytest always uses fixture connectors so AT-1–AT-16 never touch production.

Tests never read the real .env: Settings reads no env file (OPS_ENV_FILE=""), the auth
settings are fixed to test values, and the Azure credential loader (which calls
load_dotenv on the backend .env) is marked as already done.
"""

import os

os.environ["OPS_ENV_FILE"] = ""
os.environ["MOCK_CONNECTORS"] = "true"
os.environ["SHADOW_MODE"] = "true"
os.environ.setdefault("LLM_MODE", "hosted")
# The retired /conversations engine route stays reachable for the tests that still use it.
os.environ.setdefault("LEGACY_ENGINE", "on")
# Auth settings: an empty token means only local callers (the TestClient) are trusted.
os.environ["OPS_INTERNAL_TOKEN"] = ""
os.environ["OPS_WEBHOOK_TOKEN"] = ""
os.environ["AUTH_MODE"] = "dev"
# These suites script one model answer per call. The team has its own suites (test_team.py), and test_agentic.py runs in both modes.
os.environ.setdefault("AGENT_TEAM", "off")
os.environ.setdefault("AGENT_PLAN_REVIEW", "off")

import app.secrets.vault as _vault  # noqa: E402

_vault._credentials_loaded = True

from app.config import get_settings  # noqa: E402

get_settings.cache_clear()
