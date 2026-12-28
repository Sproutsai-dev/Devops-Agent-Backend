"""Self-checks: after every change, the agent verifies the result with read-only steps.

``checks_for(step)`` derives the reads that show whether one change did what it should. They are set in code, never by
the model, and every one is a read (tier T0), so a self-check never needs an approval and can never change anything.

  jenkins.build (a deploy)  the build result, the service's health endpoint, and the image digest running on the host
                            against the digest that was approved (when the plan pinned one)
  jenkins.set_tag           the job's config now holds the new tag
  vm.containers             the container is up (start/restart) or exited (stop), and the service is healthy
  nginx.site                nginx -t passes and the site's address answers
  aws.route53_record        the name resolves to the new value
  vm.certbot                the https URL answers with a valid certificate
  vm.cron                   the marked crontab line is installed
  vm.ssh / az.call change   the check the plan gave (args._verify), else the server's or the resource's status
  anything else             the step's own result, and the service's health when a service is named

``evaluate(check, result)`` reads one check's output and says pass, fail or unknown (unknown never counts as a pass
for a deploy watch; it is reported as "could not be verified").
"""

from __future__ import annotations

import re
import shlex
from typing import Any, Optional

_FAIL_WORDS = re.compile(r"\b(degraded|unhealthy|down|failed|failure|exited|dead|inactive|crashloop|restarting|mismatch|not running|error:)\b", re.I)
_HEALTHY = re.compile(r"\b(is healthy|healthy\b|active\b|up \d|up about|running)\b", re.I)
_NGINX_OK = re.compile(r"(syntax is ok|test is successful)", re.I)
# The console writes this for a command that ran and ended with an error.
_EXIT = re.compile(r"ended with exit code ([1-9]\d*)")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def _check(name: str, tool: str, args: dict[str, str], kind: str, job: str = "", expect: str = "", required: bool = True, target: str = "") -> dict[str, Any]:
    return {"name": name, "kind": kind, "expect": expect, "target": target, "required": required, "step": {"tool": tool, "tier": "T0", "job": job, "args": {k: str(v) for k, v in args.items() if v not in (None, "")}}}


def _service(step: dict[str, Any]) -> str:
    args = step.get("args") or {}
    return str(args.get("service") or args.get("container") or "").strip()


def checks_for(step: dict[str, Any]) -> list[dict[str, Any]]:
    """The read-only checks that verify one change. Reads themselves get no checks."""
    tool = str(step.get("tool") or "")
    args = {k: str(v) for k, v in (step.get("args") or {}).items()}
    tier = str(step.get("tier") or "T0")
    if tier == "T0" and tool not in {"jenkins.build"}:
        return []
    service = _service(step)
    machine = args.get("machine", "")
    checks: list[dict[str, Any]] = []
    if tool == "jenkins.build":
        if service:
            checks.append(_check(f"{service} health endpoint", "obs.service_health", {"service": service}, "health"))
        if args.get("digest"):
            checks.append(
                _check(
                    f"{service or 'service'} runs the approved image",
                    "obs.running_digest",
                    {"service": service, "machine": machine, "digest": args["digest"], "repo": args.get("repo", ""), "tag": args.get("pinned_tag") or args.get("tag") or args.get("TAG", "")},
                    "digest",
                    expect=args["digest"],
                )
            )
        if service:
            checks.append(_check(f"{service} errors right after the deploy", "obs.error_rate", {"service": service, "minutes": "10"}, "error_rate", required=False))
    elif tool == "jenkins.set_tag":
        tag = args.get("TAG") or args.get("tag") or ""
        if step.get("job") and tag:
            checks.append(_check(f"{step.get('job')} holds TAG={tag}", "jenkins.read_config", {"job": str(step.get("job"))}, "contains", job=str(step.get("job")), expect=tag))
    elif tool == "vm.containers":
        action = args.get("action") or "restart"
        for target in [t.strip() for t in re.split(r"\|\||,", args.get("targets") or service) if t.strip()][:10]:
            checks.append(_check(f"{target} is {'stopped' if action == 'stop' else 'running'}", "vm.status", {"service": target, "machine": machine}, "stopped" if action == "stop" else "running", target=target))
        if action != "stop" and service:
            checks.append(_check(f"{service} health endpoint", "obs.service_health", {"service": service}, "health", required=False))
    elif tool == "nginx.site":
        checks.append(_check("nginx configuration test", "vm.ssh", {"machine": machine, "command": "sudo nginx -t 2>&1"}, "nginx"))
        domain = args.get("domain") or args.get("server_name") or ""
        if domain and args.get("action", "add") == "add":
            checks.append(_check(f"https://{domain} answers", "https.check", {"url": f"https://{domain}"}, "ok", required=False))
    elif tool == "aws.route53_record":
        if args.get("name") and args.get("action", "upsert") != "delete":
            checks.append(_check(f"{args['name']} resolves to {args.get('value', '')}", "dns.check", {"name": args["name"], "expect": args.get("value", ""), "wait_seconds": "120"}, "ok", expect=args.get("value", "")))
    elif tool == "vm.certbot":
        domain = args.get("domain") or args.get("name") or ""
        if domain:
            checks.append(_check(f"https://{domain} has a valid certificate", "https.check", {"url": f"https://{domain}"}, "ok"))
    elif tool == "vm.cron":
        name = args.get("name", "")
        user = args.get("user", "root")
        if name and re.fullmatch(r"[a-zA-Z0-9._-]{1,60}", name) and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
            checks.append(_check(f"cron line ops-cron:{name} is installed", "vm.ssh", {"machine": machine, "command": f"sudo crontab -l -u {user} | grep ops-cron:{name}"}, "contains", expect=f"ops-cron:{name}"))
    elif tool in {"vm.ssh", "az.call"}:
        verify = args.get("_verify", "")
        if verify:
            if tool == "vm.ssh":
                checks.append(_check("the plan's own check", "vm.ssh", {"machine": machine, "command": verify}, "ok", expect=args.get("_expect", "")))
            else:
                checks.append(_check("the plan's own check", "az.call", {"command": verify}, "ok", expect=args.get("_expect", "")))
        elif tool == "az.call":
            shown = _az_show(args.get("command", ""))
            if shown:
                checks.append(_check("the resource exists as expected", "az.call", {"command": shown}, "ok"))
        elif machine and service:
            checks.append(_check(f"{service} status on {machine}", "vm.status", {"service": service, "machine": machine}, "running", required=False, target=service))
    if service and tool not in {"jenkins.build", "vm.containers"} and not any(c["kind"] == "health" for c in checks):
        checks.append(_check(f"{service} health endpoint", "obs.service_health", {"service": service}, "health", required=False))
    return checks


def _az_show(command: str) -> str:
    """`az vm create -g G -n N ...` -> `az vm show -g G -n N`. Empty when it cannot be derived safely."""
    try:
        words = shlex.split(command or "")
    except ValueError:
        return ""
    if len(words) < 3 or words[0] != "az" or "create" not in words:
        return ""
    verb = words.index("create")
    keep: list[str] = []
    for flag in ("-g", "--resource-group", "-n", "--name"):
        if flag in words:
            at = words.index(flag)
            if at + 1 < len(words):
                keep += [flag, words[at + 1]]
    if len(keep) < 4:
        return ""
    return " ".join(shlex.quote(w) for w in words[:verb] + ["show"] + keep)


def _target_rows(text: str, target: str) -> tuple[list[str], bool]:
    """(the lines about exactly this container, whether only longer names such as api-worker for api were listed)."""
    if not target:
        return [], False
    exact = re.compile(rf"(?<![\w./:-]){re.escape(target)}(?![\w.:-])", re.I)
    state = re.compile(r"\b(up (\d|about|less)|exited|created|dead|restarting|paused|removal)\b", re.I)
    rows = [line for line in text.split("\n") if state.search(line)]
    mine = [line for line in rows if exact.search(line)]
    return mine, bool(rows) and not mine


def _running(text: str, target: str) -> Optional[bool]:
    mine, others = _target_rows(text, target)
    if others:
        # A systemd unit of that name still counts; another container with a longer name does not.
        return True if re.search(r"(?m)^\s*active\b", text) else None
    text = "\n".join(mine) or text
    up = bool(re.search(r"\bup \d|\bup about|\bup less|\bactive\b|\brunning\b", text, re.I))
    if mine and re.search(r"\(unhealthy\)|\(paused\)", text, re.I):
        return False
    if re.search(r"\b(exited|dead|inactive|restarting|created)\b", text, re.I) and not re.search(r"\bup \d|\bup about|\bup less|\bactive\b", text, re.I):
        return False
    return up or None


def _stopped(text: str, target: str) -> Optional[bool]:
    mine, others = _target_rows(text, target)
    if others:
        return None
    text = "\n".join(mine) or text
    if re.search(r"\bup \d|\bup about|\bup less\b|(?m:^\s*active\b)", text, re.I):
        return False
    return True if re.search(r"\b(exited|dead|created|inactive|stopped|not running|no such container)\b", text, re.I) else None


def evaluate(check: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """{"ok": True | False | None, "detail": str}. None means the check could not tell."""
    text = str(result.get("summary") or "")
    err = result.get("error") or {}
    if not result.get("ok") and not text:
        return {"ok": None if check["kind"] in {"health", "error_rate"} else False, "detail": str(err.get("message") or "the check did not run")[:300]}
    kind = check["kind"]
    first = text.strip().split("\n")[0][:300]
    if kind == "health":
        if "unmonitored" in text.lower():
            return {"ok": None, "detail": first}
        if re.search(r"\bdegraded\b|\bunhealthy\b|\bdown\b", text, re.I):
            return {"ok": False, "detail": first}
        return {"ok": bool(_HEALTHY.search(text)) or None, "detail": first}
    if kind == "digest":
        expected = check.get("expect", "")
        seen = set(_DIGEST.findall(text))
        if not seen:
            return {"ok": None, "detail": first or "no digest was read"}
        if expected in seen and not re.search(r"\bmismatch\b", text, re.I):
            return {"ok": True, "detail": f"running {expected[:19]}… as approved"}
        return {"ok": False, "detail": f"running {', '.join(sorted(d[:19] + '…' for d in seen))}, approved {expected[:19]}…"}
    if kind in {"running", "stopped"}:
        # An answer such as "could not sign in" shows neither state.
        if not result.get("ok"):
            return {"ok": None, "detail": first}
        target = check.get("target", "")
        return {"ok": _running(text, target) if kind == "running" else _stopped(text, target), "detail": first}
    if kind == "nginx":
        return {"ok": bool(_NGINX_OK.search(text)) and not re.search(r"\btest failed\b", text, re.I), "detail": first}
    if kind == "contains":
        if not result.get("ok"):
            return {"ok": None, "detail": first}
        # The whole value: 1.2 is not found in 1.2.3.
        expected = re.escape(check.get("expect", ""))
        return {"ok": bool(re.search(rf"(?<![\w.-]){expected}(?![\w-]|\.\w)", text)), "detail": first}
    if kind == "error_rate":
        count = error_count(text)
        return {"ok": None if count is None else True, "detail": first, "errors": count}
    # kind == "ok": the read's own verdict, plus the expected text when the plan gave one.
    expected = check.get("expect", "")
    if not result.get("ok"):
        return {"ok": False, "detail": first}
    if _EXIT.search(text):
        return {"ok": False, "detail": first}
    if expected and expected not in text:
        return {"ok": False, "detail": f"expected {expected!r}; got: {first}"}
    return {"ok": True, "detail": first}


def shows_working(tool: str, result: dict[str, Any], target: str = "") -> bool:
    """False when a read that answered says that the thing it read is down."""
    kind = {"vm.status": "running", "obs.service_health": "health"}.get(tool)
    return kind is None or evaluate({"kind": kind, "target": target}, result)["ok"] is not False


def error_count(text: str) -> Optional[int]:
    """The error-line count from an obs.error_rate reading ("error_lines=12 ..."), or None.

    A window with no log line at all is None too: silence is not proof that nothing went wrong."""
    if re.search(r"\btotal_lines\s*=\s*0\b", text or ""):
        return None
    match = re.search(r"error_lines\s*=\s*(\d+)", text or "")
    return int(match.group(1)) if match else None


def verdict(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Whole verdict over the checks of one change: failed when a required check failed, verified when every
    required check passed, unverified when some required check could not tell."""
    failed = [r for r in results if r.get("required") and r.get("ok") is False]
    unknown = [r for r in results if r.get("required") and r.get("ok") is None]
    if failed:
        return {"status": "failed", "failed": failed, "unknown": unknown}
    if unknown:
        return {"status": "unverified", "failed": [], "unknown": unknown}
    return {"status": "verified" if results else "no_checks", "failed": [], "unknown": []}
