"""The period of a log read: what the person asked for, or 30 minutes when they gave no time."""

from __future__ import annotations

import pytest

from app.agentic.loop import _evidence_plan
from app.decide.logtime import log_minutes, minutes_named, with_log_period
from app.mcp.server import call_tool, investigation_steps


@pytest.mark.parametrize(
    "text, minutes",
    [
        ("check the last 2 hours logs of email", 120),
        ("show 5 hours logs", 300),
        ("errors in the last hour", 60),
        ("past 45 mins", 45),
        ("last half an hour", 30),
        ("last couple of hours", 120),
        ("last 24h", 1440),
        ("last 90 days", 43200),
        ("show logs for email", None),
        ("the job runs every 5 minutes, show its logs", None),
        ("it fails 3 times a day", None),
        ("logs of resume-match-2", None),
    ],
)
def test_minutes_named(text, minutes):
    assert minutes_named(text) == minutes
    assert log_minutes(text) == (minutes or 30)


def test_a_drafted_log_command_gets_the_period():
    assert with_log_period("docker logs api | grep -i error", "why did api fail in the last 5 hours") == "docker logs --since 300m api | grep -i error"
    assert with_log_period("docker logs api", "why did api fail") == "docker logs --since 30m api"
    assert with_log_period("docker logs --tail 50 api", "show the newest 50 lines") == "docker logs --tail 50 api"
    assert with_log_period("docker logs --since 2h api", "last 5 hours") == "docker logs --since 2h api"
    assert with_log_period("docker logs api", "run docker logs api on dgx-1") == "docker logs api"
    assert with_log_period("journalctl -u nginx", "last 2 hours") == "journalctl --since '120 minutes ago' -u nginx"
    assert with_log_period("df -h", "last 2 hours") == "df -h"


def test_the_loop_and_the_tool_server_pass_the_period_on():
    plan = dict(_evidence_plan({"service": "email", "question": "fix email, it failed in the last 5 hours"}))
    assert "last 5 hours" in plan["logs.search"]["args"]["question"]
    assert plan["obs.error_rate"]["args"]["minutes"] == "300"
    assert dict(_evidence_plan({"service": "email"}))["obs.error_rate"]["args"]["minutes"] == "30"

    seen = []

    class World:
        class obs:
            @staticmethod
            def logs(app, container, since):
                seen.append(since)
                return {"samples": []}

    for prompt in ("email logs for the last 2 hours", "email logs"):
        step = next(s for s in investigation_steps(prompt, "email", "email", "member") if s["tool"] == "logs.search")
        assert call_tool("logs.search", step["args"], World, role="member")["ok"]
    assert seen == ["120m", "30m"]


def test_more_ways_to_say_a_period():
    for text, minutes in (("last 24-hour logs", 1440), ("the last couple hours", 120), ("last month", 43200), ("every 5 minutes", None)):
        assert minutes_named(text) == minutes, text
