"""Automatic investigations of alerts and failed builds. They are off: alerts are sent as notices, and an investigation
runs when a person asks for one. AGENT_AUTO_INVESTIGATE=on turns on what is described here.

Sources:
  * Alertmanager webhook (POST /webhooks/alertmanager): every firing alert at or above AGENT_TRIGGER_MIN_SEVERITY;
  * Jenkins webhook (POST /webhooks/jenkins): a build that finished FAILURE or UNSTABLE (Notification plugin
    payloads, or a plain {"job", "build", "result"} body from a post-build step);
  * a console run that failed (the console reports it);
  * pollers, for when no webhook is configured: failed Jenkins builds and firing Prometheus alerts, read through
    the console every AGENT_POLL_SECONDS (default 300) with read-only tools.

Every trigger is deduplicated by a fingerprint (alert name + service, or the job) with a cooldown
(AGENT_TRIGGER_COOLDOWN_MINUTES, default 30), so a flapping alert opens one investigation, not fifty. An alert that
keeps firing is one problem: it is not investigated again until it has been quiet for the cooldown and fires anew. An
investigation runs reads at once; any change it proposes waits for an admin's approval like every other change
(and is reviewed first below 90% confidence). The kill switch turns all of this off too.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

from app.decide.store import DocStore, default_store, now_iso

logger = logging.getLogger(__name__)

COLLECTION = "agent_triggers"
_SEVERITY = {"none": 0, "info": 1, "warning": 2, "high": 3, "error": 3, "critical": 4, "page": 4}


def enabled() -> bool:
    if os.environ.get("AGENT_AUTO_INVESTIGATE", "off").strip().lower() not in {"1", "on", "true", "yes"}:
        return False
    try:
        from app.decide.gates import system_state

        if system_state().get("kill_switch"):
            return False
    except Exception:
        pass
    return True


def cooldown_minutes() -> float:
    try:
        return float(os.environ.get("AGENT_TRIGGER_COOLDOWN_MINUTES", "30"))
    except ValueError:
        return 30.0


def min_severity() -> int:
    return _SEVERITY.get(os.environ.get("AGENT_TRIGGER_MIN_SEVERITY", "warning").strip().lower(), 2)


def _fingerprint(*parts: Any) -> str:
    return hashlib.sha1("|".join(str(p or "").lower() for p in parts).encode()).hexdigest()[:20]


# Normalizers ----------------------------------------------------------------------------------------------


def from_alertmanager(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Firing alerts at or above the minimum severity, as incidents."""
    out = []
    for alert in (payload or {}).get("alerts") or []:
        if str(alert.get("status") or payload.get("status") or "firing") != "firing":
            continue
        labels = alert.get("labels") or {}
        annotations = alert.get("annotations") or {}
        severity = str(labels.get("severity") or "warning").lower()
        if _SEVERITY.get(severity, 2) < min_severity():
            continue
        name = str(labels.get("alertname") or "alert")
        service = str(labels.get("service") or labels.get("container") or labels.get("job") or labels.get("app") or "")
        instance = str(labels.get("instance") or "")
        out.append(
            {
                "kind": "alert",
                "alertname": name,
                "service": service,
                "machine": str(labels.get("machine") or labels.get("host") or labels.get("nodename") or ""),
                "instance": instance,
                "severity": severity,
                "summary": str(annotations.get("summary") or annotations.get("description") or name)[:500],
                "started_at": str(alert.get("startsAt") or ""),
                "fingerprint": _fingerprint("alert", name, service or instance),
                "source": "alertmanager",
            }
        )
    return out


def from_jenkins(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """A finished failed build, from the Notification plugin or a plain post-build body."""
    body = payload or {}
    build = body.get("build") if isinstance(body.get("build"), dict) else {}
    job = str(body.get("job") or body.get("fullName") or body.get("name") or build.get("full_name") or "")
    number = str(build.get("number") or body.get("number") or (body.get("build") if not isinstance(body.get("build"), dict) else "") or "")
    phase = str(build.get("phase") or body.get("phase") or "COMPLETED").upper()
    result = str(build.get("status") or body.get("result") or body.get("status") or "").upper()
    if not job or phase not in {"COMPLETED", "FINALIZED", "FINISHED"} or result not in {"FAILURE", "UNSTABLE", "FAILED"}:
        return []
    params = build.get("parameters") or body.get("parameters") or {}
    service = str(body.get("service") or (params.get("service") if isinstance(params, dict) else "") or "")
    return [
        {
            "kind": "build",
            "system": "jenkins",
            "job": job,
            "build": number,
            "result": result,
            "service": service,
            "url": str(build.get("full_url") or body.get("url") or ""),
            "summary": f"Jenkins {job} #{number} finished {result}.",
            "fingerprint": _fingerprint("build", job),
            "source": "jenkins",
        }
    ]


def from_failed_run(body: dict[str, Any]) -> list[dict[str, Any]]:
    """A console run that failed: the failed step, its error class and the service."""
    failure = body.get("failure") or {}
    if not failure:
        return []
    service = str(body.get("service") or (failure.get("args") or {}).get("service") or "")
    return [
        {
            "kind": "run",
            "system": str(failure.get("system") or ""),
            "tool": str(failure.get("tool") or ""),
            "job": str(failure.get("job") or ""),
            "args": failure.get("args") or {},
            "error_class": str(failure.get("error_class") or "error"),
            "message": str(failure.get("message") or "")[:500],
            "service": service,
            "run_id": str(body.get("run_id") or ""),
            "summary": f"Run {body.get('run_id', '')} failed at {failure.get('tool', 'a step')}: {str(failure.get('message') or '')[:200]}",
            "fingerprint": _fingerprint("run", failure.get("tool"), failure.get("error_class"), service),
            "source": "console",
        }
    ]


# An alert that keeps firing ---------------------------------------------------------------------------------


def _member(incident: dict[str, Any]) -> str:
    """What exactly fires. Another server, or a higher severity, under the same alert name is a new problem."""
    return "|".join(str(incident.get(k) or "").lower() for k in ("instance", "machine", "severity"))


def _still_firing(prior: dict[str, Any], incident: dict[str, Any], now: datetime) -> bool:
    """Whether this alert was investigated already and has not been quiet since."""
    if incident.get("kind") != "alert":
        return False
    # At least three polls, so one missed poll does not look like an alert that ended.
    quiet = timedelta(minutes=max(cooldown_minutes(), 3 * poll_seconds() / 60))
    for item in prior.get("firing") or []:
        if item.get("member") != _member(incident):
            continue
        if item.get("started_at") and item["started_at"] == incident.get("started_at"):
            return True
        try:
            return datetime.fromisoformat(str(item.get("seen_at") or "")) > now - quiet
        except ValueError:
            return False
    return False


def _mark_firing(prior: dict[str, Any], incidents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The alerts already investigated under this fingerprint, with these ones seen just now."""
    rows = {str(item.get("member")): item for item in prior.get("firing") or []}
    for incident in incidents:
        # Popped first, so the newest stay when the list is cut.
        rows.pop(_member(incident), None)
        rows[_member(incident)] = {"member": _member(incident), "started_at": incident.get("started_at", ""), "seen_at": now_iso()}
    return list(rows.values())[-100:]


def _interrupted(db: DocStore, remediation_id: Any) -> bool:
    """A restart cut the investigation off, so the problem was never explained and may be looked at again."""
    return bool(remediation_id) and bool((db.get("remediations", str(remediation_id)) or {}).get("interrupted"))


# Opening investigations -------------------------------------------------------------------------------------


def _title(incident: dict[str, Any]) -> str:
    if incident["kind"] == "alert":
        return f"Alert {incident['alertname']}{' on ' + incident['service'] if incident.get('service') else ''}: investigating"
    if incident["kind"] == "build":
        return f"Jenkins {incident['job']} #{incident.get('build', '')} failed: investigating"
    return f"Failed run{' on ' + incident['service'] if incident.get('service') else ''}: investigating"


def record_alert(payload: str, store: Optional[DocStore] = None) -> str:
    """Keep what Alertmanager sent, secrets removed, and return its id. A store error never stops the investigation."""
    try:
        db = store or default_store()
        return str(db.put("alerts", db.next_id("AL"), {"payload": payload})["id"])
    except Exception as exc:
        logger.warning("alert not stored error=%s", type(exc).__name__)
        return ""


def link_alert(alert_id: str, outcomes: list[dict[str, Any]], store: Optional[DocStore] = None) -> None:
    """Name the investigations this alert opened, or joined, on its record."""
    found = list(dict.fromkeys(str(o["remediation_id"]) for o in outcomes if o.get("remediation_id")))
    if not alert_id or not found:
        return
    try:
        (store or default_store()).claim("alerts", alert_id, {}, {"remediation_ids": found})
    except Exception as exc:
        logger.warning("alert not linked error=%s", type(exc).__name__)


def handle(incidents: list[dict[str, Any]], store: Optional[DocStore] = None, starter: Optional[Callable[[dict[str, Any], str, str], dict[str, Any]]] = None, notify: Optional[Callable[[dict[str, Any]], None]] = None) -> list[dict[str, Any]]:
    """Dedupe, record and open an investigation for each new incident. Returns what happened to each."""
    db = store or default_store()
    outcomes = []
    if not enabled():
        return [{"fingerprint": i.get("fingerprint"), "action": "ignored", "reason": "automatic investigations are off"} for i in incidents]
    if starter is None:
        from app.decide.remediation import get_remediations

        starter = get_remediations().start_investigation
    if notify is None:
        notify = notify_console
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=cooldown_minutes())
    for incident in incidents:
        fp = incident["fingerprint"]
        prior = db.get(COLLECTION, fp) or {}
        last = prior.get("last_opened_at") or ""
        try:
            recent = bool(last) and datetime.fromisoformat(last) > cutoff
        except ValueError:
            recent = False
        ongoing = _still_firing(prior, incident, now) and not _interrupted(db, prior.get("remediation_id"))
        if (recent or ongoing) and prior.get("remediation_id"):
            firing = {"firing": _mark_firing(prior, [incident])} if ongoing else {}
            db.put(COLLECTION, fp, {**{k: v for k, v in prior.items() if k not in {"_id", "version", "created_at", "updated_at"}}, "repeats": int(prior.get("repeats") or 0) + 1, "last_seen_at": now_iso(), **firing})
            outcomes.append({"fingerprint": fp, "action": "deduplicated", "remediation_id": prior.get("remediation_id")})
            continue
        title = _title(incident)
        try:
            loop = starter(incident, title, fp)
        except Exception as exc:
            logger.warning("investigation not opened fingerprint=%s error=%s", fp, type(exc).__name__)
            outcomes.append({"fingerprint": fp, "action": "failed", "reason": f"{type(exc).__name__}: {exc}"[:300]})
            continue
        # The investigation covers every server this alert fires for right now.
        together = [i for i in incidents if i["fingerprint"] == fp and i.get("kind") == "alert"]
        db.put(COLLECTION, fp, {"fingerprint": fp, "firing": _mark_firing(prior, together), "incident": incident, "title": title, "remediation_id": loop.get("id", ""), "last_opened_at": now_iso(), "last_seen_at": now_iso(), "repeats": 0, "opened": int(prior.get("opened") or 0) + 1})
        event = {"kind": "investigation", "remediation_id": loop.get("id", ""), "title": title, "service": incident.get("service", ""), "source": incident.get("source", ""), "summary": incident.get("summary", "")}
        try:
            notify(event)
        except Exception as exc:
            logger.info("console not told about investigation id=%s error=%s", loop.get("id"), type(exc).__name__)
        outcomes.append({"fingerprint": fp, "action": "opened", "remediation_id": loop.get("id", ""), "title": title})
    return outcomes


def notify_console(event: dict[str, Any]) -> None:
    """Tell the console a loop started or finished, so it shows a run and a notice. Best effort."""
    token = os.environ.get("OPS_INTERNAL_TOKEN", "")
    if not token:
        return
    import httpx

    from app.engine_process import engine_url

    base = engine_url()
    with httpx.Client(timeout=10) as client:
        client.post(f"{base}/api/v1/internal/agent-event", headers={"x-ops-token": token, "content-type": "application/json"}, content=json.dumps(event))


def tell_alerts(payload: dict[str, Any]) -> None:
    """Hand the alerts of a webhook to the console, which tells people once about each. Best effort."""
    keep = ("status", "labels", "annotations")
    alerts = [{k: a.get(k) or payload.get(k) for k in keep} for a in (payload or {}).get("alerts") or [] if isinstance(a, dict)]
    if not alerts:
        return
    try:
        notify_console({"kind": "alerts", "alerts": alerts[:200]})
    except Exception as exc:
        logger.warning("console not told about alerts error=%s", type(exc).__name__)


# Pollers ---------------------------------------------------------------------------------------------------


def _parse_lines(summary: str) -> list[dict[str, Any]]:
    """Poll tools answer one JSON object per line after a header line."""
    rows = []
    for line in (summary or "").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    return rows


def poll_once(execute: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]], store: Optional[DocStore] = None, starter: Any = None, notify: Any = None) -> list[dict[str, Any]]:
    """One poll: failed Jenkins builds and firing Prometheus alerts since the last poll."""
    minutes = str(max(5, int(poll_seconds() // 60) + 5))
    incidents: list[dict[str, Any]] = []
    jobs = execute({"tool": "jenkins.recent_failures", "tier": "T0", "args": {"minutes": minutes}}, {"poll": True})
    if jobs.get("ok"):
        for row in _parse_lines(str(jobs.get("summary") or "")):
            incidents += from_jenkins({"job": row.get("job"), "build": row.get("build"), "result": row.get("result"), "url": row.get("url"), "service": row.get("service", "")})
    alerts = execute({"tool": "prom.alerts", "tier": "T0", "args": {}}, {"poll": True})
    if alerts.get("ok"):
        rows = _parse_lines(str(alerts.get("summary") or ""))
        incidents += from_alertmanager({"status": "firing", "alerts": [{"status": "firing", "labels": r.get("labels") or {}, "annotations": r.get("annotations") or {}, "startsAt": r.get("activeAt", "")} for r in rows]})
    return handle(incidents, store=store, starter=starter, notify=notify) if incidents else []


def poll_seconds() -> float:
    try:
        return max(60.0, float(os.environ.get("AGENT_POLL_SECONDS", "300")))
    except ValueError:
        return 300.0


_poller: Optional[threading.Thread] = None


def start_poller() -> bool:
    """Start the background poller once. Off unless AGENT_AUTO_INVESTIGATE=on; AGENT_POLL=off keeps only the webhooks."""
    global _poller
    if _poller is not None or not enabled() or os.environ.get("AGENT_POLL", "on").lower() in {"0", "off", "false", "no"}:
        return False
    if os.environ.get("MOCK_CONNECTORS", "").lower() == "true" or not os.environ.get("OPS_INTERNAL_TOKEN"):
        return False
    from app.graphs.tools import ConsoleExecutor

    execute = ConsoleExecutor(timeout=60)

    def loop() -> None:
        while True:
            time.sleep(poll_seconds())
            if not enabled():
                continue
            try:
                poll_once(execute)
            except Exception as exc:
                logger.info("trigger poll failed error=%s", type(exc).__name__)

    _poller = threading.Thread(target=loop, name="agent-trigger-poller", daemon=True)
    _poller.start()
    return True
