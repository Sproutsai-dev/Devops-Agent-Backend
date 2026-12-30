"""Security audit: telling an order for one, and turning "fix finding A-1B2C3D" into a plan.

The audit itself only reads (engine/lib/audit). It stores its findings in ``security_audits``, each with the exact steps
that fix it when the agent can do that safely. This module picks the finding the person means and plans those stored
steps. Such a plan always waits for an admin's approval, whatever the settings say about an admin's own changes.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Optional

AUDITS = "security_audits"
ALLOW = "__ALLOW__"
MAX_STEPS = 16
MORE = "More context from the person:"

_ID = re.compile(r"\bA-([0-9A-F]{6})\b", re.I)
_LEVELS = ("critical", "high", "medium", "low")

# Asking for an audit ---------------------------------------------------------------------------------------

_SUBJECT = r"(?:infra\w*|clouds?|accounts?|azure|aws|gcp|google cloud|servers?|vms?|machines?|containers?|nginx|dns|domains?|network|storage(?: accounts?)?|monitoring|systems?|environment|everything)"
_AUDIT = [re.compile(p, re.I) for p in (
    r"\bsecurity\s+(?:\w+\s+)?(?:audit|scan|check|review|assessment|diagnos\w+|test|report|holes?|issues?|problems?|posture)\b",
    r"\b(?:audit|diagnos(?:e|tics?|is)|scan|assess\w*|pen ?test)\b[^.?!\n]{0,60}\b" + _SUBJECT + r"\b[^.?!\n]{0,80}\b(?:secur\w+|loop ?holes?|leaks?|attack\w*|hack\w*|vulnerab\w+|holes?)\b",
    r"\b(?:full|complete|detailed|deep|entire|whole)\s+(?:\w+\s+){0,2}(?:audit|diagnos(?:tics?|is)|scan)\b(?=[^.?!\n]*\b" + _SUBJECT + r"\b)",
    r"\b(?:run|do|start|perform|give me|make|launch)\s+(?:an?|the|another)?\s*(?:\w+\s+)?(?:audit|vulnerability scan)\b(?!\s+(?:logs?|trail))",
    r"^\s*audit\b(?!\s+(?:logs?|trail|history|entries))",
    r"\b(?:find|show|list|check|look|search|scan|detect|any|are there)\b[^.?!\n]{0,60}\b(?:loop ?holes?|data leaks?|vulnerabilit\w+|security (?:holes?|gaps?)|hacker attacks?)\b",
    r"\b(?:are|were|was|is|have|has|am|did)\b[^.?!\n]{0,40}\b(?:hacked|breached|attacked|compromised)\b",
    r"\b(?:what|which|anything|something|is|are)\b[^.?!\n]{0,60}\b(?:open|exposed|public|reachable)\b[^.?!\n]{0,20}\b(?:to|from|on|over) the (?:whole |entire |open )?internet\b",
    r"\b(?:is|are)\s+(?:my|our|the|all)\b[^.?!\n]{0,40}\b" + _SUBJECT + r"\s+(?:\w+\s+)?(?:secured?|safe|protected)\b",
    r"\bddos\w*\b[^.?!\n]{0,40}\b(?:servers?|vms?|infra\w*|sites?|websites?|network|us|me|protect\w*)\b",
    r"\b(?:anyone|anybody|someone|somebody|who|hackers?|attackers?)\b[^.?!\n]{0,20}\b(?:attacking|hacking|breaking into)\b",
    r"\b(?:which|what|list|show|find|check)\b[^.?!\n]{0,30}\b(?:public ips?|ports?|servers?|vms?|storage accounts?|buckets?|databases?)\b[^.?!\n]{0,20}\bexposed\b",
)]
_NOT_AUDIT = re.compile(
    r"\baudit (?:logs?|trail|history|entries)\b|\b(?:cost|costs|bill|billing|spend|spending|savings)\b"
    r"|^\s*(?:explain|describe|tell me (?:about|how)|how (?:do|does|can|should|would|to)|what (?:is|does) (?:a |an |the )?(?:security )?audit|why|when)\b"
    r"|\b(?:last|previous|latest|earlier) (?:security )?audit\b|\bnpm audit\b|\bpip-audit\b", re.I)
_SCOPES = (
    ("azure", r"\b(?:azure|key ?vaults?|nsgs?)\b"), ("aws", r"\b(?:aws|amazon|s3|ec2|iam|route ?53)\b"), ("gcp", r"\b(?:gcp|google cloud)\b"),
    ("servers", r"\b(?:servers?|vms?|virtual machines?|containers?|docker|nginx|ssh)\b"),
    ("dns", r"\b(?:dns|domains?|sub-?domains?|certificates?|ssl)\b"), ("monitoring", r"\b(?:monitoring|prometheus|grafana|loki|jenkins)\b"),
)
_DOMAIN = re.compile(r"(?<![\w@./-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ai|dev|app|co|in|uk|de|eu|us|cloud|tech|info|biz|xyz|me))(?![\w-])", re.I)


def is_audit_order(text: str) -> bool:
    first = (text or "").split("\n\n")[0]
    return not _NOT_AUDIT.search(first) and not fix_target(text) and any(p.search(first) for p in _AUDIT)


def audit_args(text: str, machines: list[str]) -> dict[str, str]:
    """The part of the estate the words name. Two parts or none means all of it."""
    first = (text or "").split("\n\n")[0]
    args: dict[str, str] = {}
    named = [m for m in sorted(machines, key=len, reverse=True) if len(m) > 3 and re.search(rf"(?<![\w-]){re.escape(m)}(?![\w-])", first, re.I)]
    domain = _DOMAIN.search(first)
    if len(named) == 1 or (named and all(n in named[0] for n in named)):
        return {"scope": "servers", "target": named[0]}
    whole = re.search(r"\b(?:every ?thing|entire|whole|all (?:my|our|the) (?:infra\w*|clouds?|accounts?|cloud accounts?)|full)\b", first, re.I)
    scopes = [name for name, pattern in _SCOPES if re.search(pattern, first, re.I)]
    if domain:
        args["domain"] = domain.group(1).lower()
        if not scopes and not whole:
            scopes = ["dns"]
    if len(scopes) == 1:
        args["scope"] = scopes[0]
    else:
        args["scope"] = "all"
    return args


def audit_outcome(text: str, machines: list[str]) -> Any:
    from app.decide.planner import Outcome

    return Outcome("plan", "security", steps=[{"id": 1, "tool": "security.audit", "tier": "T0", "args": audit_args(text, machines), "confidence": 100}])


# Fixing what it found ----------------------------------------------------------------------------------------

_FIX = r"(?:fix|repair|resolve|remediate|close|solve|apply (?:the )?(?:fix|solution)(?: (?:for|to|of))?|handle|patch)"
_ORDER = re.compile(rf"^\s*(?:(?:please|pls|now|ok(?:ay)?|yes|and|then|go ahead(?: and)?|can you|could you|you can|i want you to)[,\s]+)*{_FIX}\b", re.I)
_NUMBER = re.compile(r"\b(?:findings?|issues?|numbers?|problems?|#)\s*(?:number\s*|no\.?\s*|#\s*)?(\d{1,3})\b(?!\.)", re.I)
_LEVEL = re.compile(r"\b(critical|high|medium|low)\b(?:[^.?!\n]{0,40})\b(?:findings?|issues?|problems?|loop ?holes?|ones)\b", re.I)
_ALL = re.compile(r"\b(?:all|every|everything)\b[^.?!\n]{0,40}\b(?:findings?|audit|loop ?holes?|security (?:issues?|problems?|holes?))\b|\b(?:findings|loop ?holes)\b", re.I)


def fix_target(text: str) -> Optional[dict[str, Any]]:
    """Which findings an order to fix names, or None when it is not an order to fix a finding."""
    first = (text or "").split("\n\n")[0]
    if not _ORDER.search(first):
        return None
    ids = list(dict.fromkeys(f"A-{m.upper()}" for m in _ID.findall(first)))
    if ids:
        return {"ids": ids}
    if number := _NUMBER.search(first):
        # "fix issue 214" can be a GitHub issue. Only a chat with an audit reads it as a finding (see plan_fix).
        return {"number": int(number.group(1)), "sure": bool(re.search(r"\bfinding", first, re.I))}
    if level := _LEVEL.search(first):
        return {"level": level.group(1).lower(), "sure": bool(re.search(r"\b(?:finding|audit|security|loop)", first, re.I))}
    if _ALL.search(first):
        return {"all": True, "sure": True}
    return None


def _load(row: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        found = json.loads(row.get("findings_json") or "[]")
    except ValueError:
        return []
    return [f for f in found if isinstance(f, dict)]


def _latest(store: Any, chat_id: str, ids: list[str]) -> tuple[Optional[dict[str, Any]], bool]:
    """(the audit the person means, whether it is of this chat)."""
    for own, filt in ((True, {"chat_id": chat_id}), (False, {})):
        rows = store.find(AUDITS, filt, sort_key="created_at", descending=True, limit=20)
        for row in rows:
            if not ids or any(f.get("id") in ids for f in _load(row)):
                return row, own
    return None, False


_SPEAKS = re.compile(r"\b(?:audit|loop ?holes?|(?:security|audit) (?:findings?|issues?|problems?|report))\b", re.I)


def after_audit(text: str, chat_id: str, store: Any) -> bool:
    """Whether a change may come from an audit: "fix them" in its chat, or "close the ports of the audit" in another.
    Such a change waits for an approval, also with DECIDE_ADMIN_WRITES_NEED_APPROVAL=off."""
    return bool(_SPEAKS.search((text or "").split("\n\n")[0])) or bool(chat_id and store.find(AUDITS, {"chat_id": chat_id}, limit=1))


def addresses(text: str) -> tuple[list[str], str]:
    """The addresses a person names, as ranges, and why one was refused."""
    out: list[str] = []
    for word in re.findall(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![\w.]*\d)", text or ""):
        try:
            net = ipaddress.ip_network(word, strict=False)
        except ValueError:
            return [], f"{word} is not a valid address."
        if net.prefixlen < 16:
            return [], f"{word} covers {net.num_addresses:,} addresses. That is too wide to be safe."
        out.append(str(net))
    return list(dict.fromkeys(out)), ""


_NOBODY = re.compile(r"\b(?:no ?body|no one|none|nothing|completely|fully|entirely|for (?:everyone|everybody|all)|close it|close them|not needed)\b", re.I)


def _allow(value: Any, ranges: list[str]) -> Any:
    """The stored value with ALLOW replaced. A list item that holds it is repeated for each address."""
    if isinstance(value, dict):
        return {k: _allow(v, ranges) for k, v in value.items()}
    if isinstance(value, list):
        out: list[Any] = []
        for item in value:
            if ALLOW in json.dumps(item) and isinstance(item, dict) and any(v == ALLOW for v in item.values()):
                out += [{k: one if v == ALLOW else v for k, v in item.items()} for one in ranges]
            else:
                out.append(_allow(item, ranges))
        return out
    return value


def _filled(step: dict[str, Any], ranges: list[str]) -> dict[str, Any]:
    args = {}
    for key, value in (step.get("args") or {}).items():
        if isinstance(value, str) and ALLOW in value:
            try:
                value = json.dumps(_allow(json.loads(value), ranges), sort_keys=True)
            except ValueError:
                value = value.replace(ALLOW, " ".join(ranges))
        args[key] = value
    return {**step, "args": args}


def _tier(step: dict[str, Any]) -> str:
    from app.decide.planner import ssh_tier, tier_of

    args = step.get("args") or {}
    return ssh_tier(str(args.get("command") or ""))[0] if step["tool"] == "vm.ssh" else tier_of(step["tool"], args)


_SCOPE_OF = {"azure": "azure", "aws": "aws", "gcp": "gcp", "server": "servers", "dns": "dns", "monitoring": "monitoring"}


def _checks(found: list[dict[str, Any]], audit: dict[str, Any]) -> list[dict[str, str]]:
    """One look at each place that was changed: is the finding gone?"""
    groups: dict[tuple[str, str], list[str]] = {}
    for f in found:
        source = str(f.get("source"))
        target = str(f.get("target") or "").split(": ")[0] if source == "server" else ""
        groups.setdefault((_SCOPE_OF.get(source, "all"), target), []).append(f["id"])
    return [{"scope": scope, "only": ",".join(ids), **({"target": target} if target else {}), **({"domain": audit["domain"]} if audit.get("domain") else {})} for (scope, target), ids in groups.items()]


def _advice(f: dict[str, Any]) -> str:
    rows = [f"**{f['id']} {f['title']}**", "", str(f.get("evidence") or ""), "", "Solution:"]
    rows += [f"{n}. {line}" for n, line in enumerate(f.get("solution") or [], start=1)]
    if f.get("commands"):
        rows += ["", "Commands:", "```", *f["commands"], "```"]
    if f.get("effect"):
        rows += ["", f"What it changes: {f['effect']}"]
    return "\n".join(rows)


def plan_fix(text: str, chat_id: str, store: Any, can_plan: bool) -> Any:
    """An Outcome, or a question for the planning model (text), or None when this is not about an audit finding."""
    from app.decide.planner import Outcome

    wanted = fix_target(text)
    if wanted is None:
        return None
    audit, own = _latest(store, chat_id, wanted.get("ids") or [])
    if audit is None or (not own and "ids" not in wanted and not wanted.get("sure")):
        if "ids" not in wanted and not wanted.get("sure"):
            return None
        reply = Outcome("reply", "security", reply=f"{', '.join(wanted['ids'])} is not in any stored audit." if wanted.get("ids") else "There is no stored security audit yet, so there is no finding to fix.")
        reply.ask = {"question": "Run a security audit first?", "suggestions": ["Run a full security audit"]}
        return reply
    everything = _load(audit)
    problems = [f for f in everything if f.get("severity") != "info"]
    if wanted.get("ids"):
        picked = [f for f in everything if f["id"] in wanted["ids"]]
    elif "number" in wanted:
        picked = everything[wanted["number"] - 1 : wanted["number"]] if wanted["number"] > 0 else []
    elif wanted.get("level"):
        picked = [f for f in problems if f.get("severity") == wanted["level"]]
    else:
        picked = problems
    when = str(audit.get("created_at") or "")[:16].replace("T", " ")
    if not picked:
        return Outcome("reply", "security", reply=f"The audit of {when} UTC has no such finding. It has {len(everything)} in total.")
    several = len(picked) > 1
    ready = [f for f in picked if f.get("fix") or (f.get("keepSome") or {}).get("steps")]
    if not ready:
        one = picked[0]
        # Google Cloud is connected for reading only, and an account's owner has to do sign-in things themselves.
        if several or not can_plan or one.get("source") in {"gcp", "dns"} or one.get("area") == "Attack signs":
            shown = "\n\n".join(_advice(f) for f in picked[:10])
            return Outcome("reply", "security", reply=f"The agent has no safe steps of its own for {'these' if several else 'this one'}, so nothing was changed. This is what to do:\n\n{shown}")
        return (
            f"Repair this finding of the security audit on {one.get('target')}: {one['title']}. {one.get('evidence')} "
            f"What the audit advises: {' '.join(one.get('solution') or [])} "
            + (f"Commands it suggests, with places to fill in: {' | '.join(one['commands'])}. " if one.get("commands") else "")
            + (f"What the change affects: {one['effect']} " if one.get("effect") else "")
            + "Plan the exact change as an operation, with a reading before it and a check after it. Ask for every value that is not known, never guess one, and never read or print a password."
            + (f"\n\n{text.split(MORE, 1)[1].strip()}" if MORE in text else "")
        )

    asking = [f for f in ready if f.get("keepSome")]
    more = text.split(MORE, 1)[1] if MORE in text else ""
    said = " ".join([re.sub(_ID, " ", text.split("\n\n")[0]), more])
    ranges, refused = addresses(said)
    closed = bool(_NOBODY.search(more) or re.search(r"\b(?:completely|for (?:everyone|everybody)|allow (?:nobody|no one|none))\b", said, re.I))
    if asking and not ranges and not closed:
        first = asking[0]
        ports = sorted({int(p) for f in asking for p in f["keepSome"].get("ports") or []})
        seen = list(dict.fromkeys(a for f in asking for a in f["keepSome"].get("seen") or []))
        reply = Outcome("reply", "security", reply=(f"{refused} " if refused else "") + (
            f"I can close {'port' if len(ports) == 1 else 'ports'} {', '.join(map(str, ports[:12]))} on {', '.join(dict.fromkeys(f['target'] for f in asking))} for the internet. Nothing was changed yet.\n\n"
            f"{'Connected from outside at the audit: ' + ', '.join(seen[:8]) + '. ' if seen else ''}{first.get('effect') or ''}"))
        reply.ask = {
            "question": "Which addresses may still connect? Name them (your office, VPN, Jenkins and this agent's server), or say nobody.",
            "suggestions": ["Nobody, close it completely", *([" ".join(seen[:4])] if seen else [])],
        }
        return reply

    steps: list[dict[str, Any]] = []
    done: list[dict[str, Any]] = []
    left: list[str] = []
    seen_steps: set[str] = set()
    for f in ready:
        raw = [_filled(s, ranges) for s in f["keepSome"]["steps"]] if f.get("keepSome") and ranges else f.get("fix") or []
        built = [{"tool": str(s.get("tool")), "args": {k: str(v) for k, v in (s.get("args") or {}).items()}} for s in raw]
        tiers = [_tier(s) for s in built]
        fresh = [(s, t) for s, t in zip(built, tiers) if json.dumps(s, sort_keys=True) not in seen_steps]
        if not built or "T3" in tiers or any(ALLOW in json.dumps(s) for s in built):
            left.append(f"{f['id']} (no safe steps)")
            continue
        if len(steps) + len(fresh) + len(_checks([*done, f], audit)) > MAX_STEPS:
            left.append(f["id"])
            continue
        for s, tier in fresh:
            seen_steps.add(json.dumps(s, sort_keys=True))
            steps.append({**s, "tier": tier, "confidence": 100, "args": {**s["args"], "_expect": f"{f['id']}: {f['title']}. {f.get('effect') or ''}"[:300]}})
        done.append(f)
    left += [f["id"] for f in picked if f not in ready]
    if not done:
        return Outcome("reply", "security", reply="The steps of this fix are not allowed for the agent, so nothing was changed. This is what to do:\n\n" + "\n\n".join(_advice(f) for f in picked[:10]))
    steps += [{"tool": "security.audit", "tier": "T0", "confidence": 100, "args": check} for check in _checks(done, audit)]
    outcome = Outcome("plan", "operation", steps=[{"id": n, **s} for n, s in enumerate(steps, start=1)])
    outcome.constraints = {"must_approve": True, "audit_id": audit.get("id", ""), "findings": [f["id"] for f in done]}
    notes = [f"Fixes {', '.join(f['id'] for f in done)} from the audit of {when} UTC."]
    if left:
        notes.append(f"Not in this plan: {', '.join(left)}. Ask for them one by one.")
    outcome.reply = " ".join(notes)
    return outcome


__all__ = ["AUDITS", "addresses", "audit_args", "audit_outcome", "fix_target", "is_audit_order", "plan_fix"]
