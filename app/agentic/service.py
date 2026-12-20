"""Glue between the agent loop and the rest of the backend: the finish hook and a status summary."""

from __future__ import annotations

import logging
import os
from typing import Any

logger = logging.getLogger(__name__)

_FINISH_EVENTS = {"investigate", "watch"}


def install_finish_hook() -> None:
    """When an investigation or a deploy watch ends, the console is told, so it can show a notice and a report."""
    from app.agentic.triggers import notify_console
    from app.decide.remediation import get_remediations

    def finished(doc: dict[str, Any]) -> None:
        if doc.get("mode") not in _FINISH_EVENTS:
            return
        notify_console(
            {
                "kind": "loop_finished",
                "remediation_id": doc.get("id", ""),
                "mode": doc.get("mode"),
                "status": doc.get("status"),
                "title": doc.get("title", ""),
                "service": doc.get("service", ""),
                "summary": doc.get("stop_reason", ""),
                "run_id": (doc.get("watch") or {}).get("run_id", ""),
            }
        )

    get_remediations().on_finish = finished


def status() -> dict[str, Any]:
    from app.agentic import triggers, watch
    from app.decide.ops import review_threshold
    from app.decide.gates import admin_writes_need_approval

    return {
        "proactive": triggers.enabled(),
        "poller": triggers._poller is not None,
        "poll_seconds": triggers.poll_seconds(),
        "cooldown_minutes": triggers.cooldown_minutes(),
        "webhook_token_set": bool(os.environ.get("OPS_WEBHOOK_TOKEN")),
        "review_threshold": review_threshold(),
        "admin_writes_need_approval": admin_writes_need_approval(),
        "watch": watch.settings(),
    }
