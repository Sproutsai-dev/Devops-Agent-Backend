"""Post-deploy watch: compare errors and health after a deploy with the baseline read just before it.

A deploy is judged regressed when, over the watch window:
  * the health endpoint reads unhealthy in WATCH_CONSECUTIVE samples in a row, or
  * the error-line count is above max(baseline x WATCH_FACTOR, baseline + WATCH_MIN_DELTA) in WATCH_CONSECUTIVE
    samples in a row (with no baseline: above WATCH_MAX_ERRORS).
The baseline is counted over a longer window than one sample, so per_window() brings it to the same length first.
One noisy sample never triggers a rollback. A watch whose readings could not be taken ends "unverified", never "healthy".
"""

from __future__ import annotations

import math
import os
from typing import Any, Optional


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def settings() -> dict[str, float]:
    return {
        "minutes": _env_float("AGENT_WATCH_MINUTES", 10),
        "interval": _env_float("AGENT_WATCH_INTERVAL_SECONDS", 60),
        "factor": _env_float("AGENT_WATCH_FACTOR", 2.0),
        "min_delta": _env_float("AGENT_WATCH_MIN_DELTA", 20),
        "max_errors": _env_float("AGENT_WATCH_MAX_ERRORS", 50),
        "consecutive": max(1, int(_env_float("AGENT_WATCH_CONSECUTIVE", 2))),
    }


def samples_planned() -> int:
    s = settings()
    if s["interval"] <= 0:
        return max(int(s["consecutive"]) + 1, 3)
    return max(int(s["consecutive"]), int(s["minutes"] * 60 // max(1.0, s["interval"])))


def window_minutes() -> int:
    """How many minutes of log one sample counts. Without a pause between samples, the whole watch window."""
    s = settings()
    return max(1, int(s["interval"] // 60) if s["interval"] > 0 else int(s["minutes"]))


def per_window(count: Optional[int], minutes: float) -> Optional[int]:
    """A count taken over ``minutes``, as the count to expect in one sample's window."""
    return None if count is None else math.ceil(count * window_minutes() / max(1.0, minutes))


def threshold(baseline: Optional[int]) -> float:
    s = settings()
    if baseline is None:
        return s["max_errors"]
    return max(baseline * s["factor"], baseline + s["min_delta"])


def judge(baseline: Optional[int], samples: list[dict[str, Any]]) -> dict[str, Any]:
    """{"regressed": bool, "reason": str, "verified": bool}. samples: [{"errors": int|None, "healthy": bool|None}, ...]."""
    s = settings()
    need = int(s["consecutive"])
    limit = threshold(baseline)
    run_errors = run_health = 0
    for sample in samples:
        errors = sample.get("errors")
        run_errors = run_errors + 1 if errors is not None and errors > limit else 0
        run_health = run_health + 1 if sample.get("healthy") is False else 0
        if run_health >= need:
            return {"regressed": True, "verified": True, "reason": f"the health endpoint read unhealthy {need} times in a row"}
        if run_errors >= need:
            base = "no baseline" if baseline is None else f"baseline {baseline}"
            return {"regressed": True, "verified": True, "reason": f"error lines stayed above {int(limit)} ({base}) for {need} readings in a row: {[x.get('errors') for x in samples[-need:]]}"}
    readable = [x for x in samples if x.get("errors") is not None or x.get("healthy") is not None]
    if not readable:
        return {"regressed": False, "verified": False, "reason": "no error count or health reading could be taken after the deploy"}
    counted = [x["errors"] for x in samples if x.get("errors") is not None]
    health = [x["healthy"] for x in samples if x.get("healthy") is not None]
    # Only what was really read is claimed.
    errors_text = f"errors stayed within {int(limit)} (highest {max(counted)})" if counted else "no log line could be counted"
    health_text = "health held" if health else "the health endpoint gave no reading"
    return {"regressed": False, "verified": True, "reason": f"{errors_text} and {health_text} over {len(samples)} readings"}
