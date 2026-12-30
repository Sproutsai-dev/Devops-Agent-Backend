"""The operation layer: how each change is undone, how sure the plan is, and the Azure CLI tiers.

Every write step gets, before its plan hash is taken (so the admin approves them with the step):

- ``_rev``: reversible (undone right away), async (a provider such as Azure, AWS, Jenkins or Let's Encrypt finishes
  it on its own clock; an abort waits for it, then undoes it) or irreversible (an abort can only stop later steps).
- ``_undo``: the step that undoes it, as JSON {"tool", "args"}. It is derived here from the tool and its values;
  the planner's own undo is used only where nothing can be derived, and it is checked like any step.
- ``_async``: for async steps, what the abort waits for, in words.

The undo is part of the approved plan, so an abort never needs a second approval. Tiers are set in code.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
from typing import Any, Optional

REVERSIBLE, ASYNC, IRREVERSIBLE = "reversible", "async", "irreversible"


def review_threshold() -> int:
    """A plan below this confidence is reviewed by the person before anyone can approve it (default 90)."""
    try:
        return max(0, min(100, int(os.environ.get("DECIDE_REVIEW_THRESHOLD", "90"))))
    except ValueError:
        return 90


def review_reads() -> bool:
    return os.environ.get("DECIDE_REVIEW_READS", "off").lower() in {"on", "true", "1", "yes"}


# Azure CLI -------------------------------------------------------------------------------------------------

_AZ_REFUSED = (
    ("keyvault", "secret", "show"), ("keyvault", "secret", "download"), ("keyvault", "key", "download"), ("keyvault", "certificate", "download"),
    ("storage", "account", "keys"), ("storage", "account", "show-connection-string"), ("acr", "credential"), ("acr", "login"),
    ("ad", "sp", "create-for-rbac"), ("ad", "sp", "credential"), ("ad", "app", "credential"), ("aks", "get-credentials"),
    ("cosmosdb", "keys"), ("redis", "list-keys"), ("webapp", "deployment", "list-publishing-credentials"),
    ("webapp", "deployment", "list-publishing-profiles"), ("functionapp", "keys"), ("login",), ("logout",), ("account", "set"),
    ("account", "clear"), ("account", "get-access-token"), ("servicebus", "namespace", "authorization-rule", "keys"),
    ("eventhubs", "namespace", "authorization-rule", "keys"), ("sql", "db", "export"),
)
# Any other command whose answer is a key, a password or a connection string.
_AZ_SECRET_READ = re.compile(
    r"(?:(?<!keyvault )\b(?:keys|key|admin-key|query-key|shared-key|credential|connection-string)|\bcontainerapp secret) (?:list|show)$|"
    r"\b(?:list|show|get)-(?:[a-z-]+-)?(?:keys|key|connection-strings?|credentials?|publishing-profiles|shared-keys|access-token|secrets)$|\bgenerate-sas$|\bget-credentials$"
)
# Settings of an app: useful, but their values often are passwords. They run after approval, like a change.
_AZ_SETTINGS_READ = re.compile(r"\b(?:appsettings|app-settings) list$")
_AZ_READ_VERBS = re.compile(r"^(list|show|get|query|exists|check-name|check-name-availability|wait|what-if|version|list-[a-z-]+|show-[a-z-]+|get-[a-z-]+)$")
_AZ_DESTROY_VERBS = re.compile(
    r"^(delete[a-z-]*|purge[a-z-]*|remove[a-z-]*|deallocate|stop|power-off|reimage|redeploy|restart|reset|revoke|disable|detach|regenerate[a-z-]*|rotate[a-z-]*|run-command|invoke)$"
)
_AZ_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_.,:/=@+%\-\[\]{}*?'\"# ]{0,400}$")
# Groups whose create takes --tags. The tag lets an abort find everything the create made, also after a restart.
_AZ_TAGGABLE = (
    ("vm",), ("vmss",), ("group",), ("storage", "account"), ("network", "vnet"), ("network", "public-ip"), ("network", "nsg"), ("network", "nic"),
    ("network", "lb"), ("network", "application-gateway"), ("aks",), ("acr",), ("keyvault",), ("webapp",), ("appservice", "plan"), ("functionapp",),
    ("sql", "server"), ("sql", "db"), ("postgres", "flexible-server"), ("mysql", "flexible-server"), ("cosmosdb",), ("redis",), ("disk",),
    ("snapshot",), ("image",), ("identity",), ("containerapp",), ("containerapp", "env"), ("network", "private-dns", "zone"), ("network", "dns", "zone"),
)
# Creates Azure finishes on its own clock (minutes): an abort waits for them, then deletes what they made.
_AZ_LONG = (("vm",), ("vmss",), ("aks",), ("sql", "server"), ("postgres", "flexible-server"), ("mysql", "flexible-server"), ("cosmosdb",),
            ("redis",), ("network", "application-gateway"), ("webapp",), ("containerapp",), ("containerapp", "env"))


def az_tokens(command: str) -> list[str]:
    """The az words of a command, without a leading "az". Shell syntax is refused by the caller."""
    try:
        words = shlex.split(command or "")
    except ValueError:
        return []
    if words and words[0] == "az":
        words = words[1:]
    return words


def az_words(tokens: list[str]) -> list[str]:
    out = []
    for tok in tokens:
        if tok.startswith("-"):
            break
        out.append(tok)
    return out


def az_option(tokens: list[str], *names: str) -> str:
    for i, tok in enumerate(tokens):
        if tok in names and i + 1 < len(tokens):
            return tokens[i + 1]
        for name in names:
            if tok.startswith(name + "="):
                return tok.split("=", 1)[1]
    return ""


def _script_refused(tokens: list[str]) -> str:
    """Why a script sent to a VM through Azure would be refused over SSH too, or ""."""
    from app.policy.classifier import classify

    at = next((i for i, tok in enumerate(tokens) if tok.split("=")[0] in {"--scripts", "--script"}), -1)
    if at < 0:
        return ""
    lines = [tokens[at].split("=", 1)[1]] if "=" in tokens[at] else []
    for tok in tokens[at + 1 :]:
        if tok.startswith("--"):
            break
        lines.append(tok)
    for line in [*lines, " ".join(lines)]:
        found = classify(line, system="vm")
        if found.tier.value == "T3" and found.reason not in {"shell metacharacters rejected", "unparseable command", "empty command"}:
            return found.reason
    return ""


def az_tier(command: str) -> tuple[str, str]:
    if re.search(r"[;&|`<>\n]|\$\(", command or ""):
        return "T3", "shell syntax is not allowed in an az command"
    tokens = az_tokens(command)
    if not tokens:
        return "T3", "empty az command"
    if any(not _AZ_SAFE_TOKEN.match(t) for t in tokens):
        return "T3", "an az argument has characters that are not allowed"
    words = az_words(tokens)
    for refused in _AZ_REFUSED:
        if tuple(words[: len(refused)]) == refused:
            return "T3", f"az {' '.join(refused)} reads or hands out secrets or changes the CLI's own sign-in; it is never run"
    if words[:1] == ["rest"]:
        method = (az_option(tokens, "--method", "-m") or "get").lower()
        url = az_option(tokens, "--url", "--uri", "-u").lower()
        if re.search(r"listkeys|secrets|listcredentials|regeneratekey|publishxml", url):
            return "T3", "az rest to a key or secret endpoint is never run"
        if method == "get":
            return "T0", "az rest GET"
        return ("T2", "az rest DELETE") if method == "delete" else ("T1", f"az rest {method.upper()}")
    if not words:
        return "T3", "no az command words"
    phrase = " ".join(words)
    # Public halves and names, not secrets.
    if _AZ_SECRET_READ.search(phrase) and words[:1] != ["sshkey"] and not (phrase == "containerapp secret list" and "--show-values" not in tokens):
        return "T3", f"az {phrase} reads or hands out secrets; it is never run"
    if _AZ_SETTINGS_READ.search(phrase):
        return "T1", f"az {phrase} returns stored settings, which can hold passwords; it runs after approval"
    if words[-2:] == ["run-command", "invoke"] or words[-2:] == ["run-command", "create"]:
        why = _script_refused(tokens)
        if why:
            return "T3", f"the script is refused: {why}"
    verb = words[-1]
    if words[:2] == ["vm", "user"] or words[:2] == ["role", "assignment"] and verb in {"create", "delete"}:
        return "T2", "access change"
    if _AZ_READ_VERBS.match(verb):
        return "T0", "az read"
    if _AZ_DESTROY_VERBS.match(verb):
        return "T2", f"az {verb} removes or interrupts something"
    return "T1", f"az {verb} changes something"


def az_with_tag(command: str) -> tuple[str, str]:
    """An az create, with --tags ops-op=<token> added where the group takes tags. Returns (command, tag or "")."""
    tokens = az_tokens(command)
    words = az_words(tokens)
    if not words or words[-1] != "create" or tuple(words[:-1]) not in _AZ_TAGGABLE:
        return command, ""
    if "ops-op=" in command:
        found = re.search(r"ops-op=([a-f0-9]{10})", command)
        return command, f"ops-op={found.group(1)}" if found else ""
    token = "ops-op=" + hashlib.sha256(" ".join(tokens).encode()).hexdigest()[:10]
    if "--tags" in tokens:
        i = tokens.index("--tags")
        tokens = tokens[: i + 1] + [token] + tokens[i + 1 :]
    else:
        tokens = tokens + ["--tags", token]
    return "az " + " ".join(shlex.quote(t) for t in tokens), token


def _az_undo(args: dict[str, str]) -> tuple[str, dict[str, Any], str]:
    """(reversibility, undo step, what an abort waits for) for one az command."""
    command = str(args.get("command") or "")
    tokens = az_tokens(command)
    words = az_words(tokens)
    if not words:
        return IRREVERSIBLE, {}, ""
    verb = words[-1]
    group = tuple(words[:-1])
    name = az_option(tokens, "--name", "-n")
    rg = az_option(tokens, "--resource-group", "-g")
    tag = (re.search(r"ops-op=[a-f0-9]{10}", command) or [""])[0] if "ops-op=" in command else ""
    if tuple(words) == ("network", "nsg", "rule", "create"):
        # A rule is part of its firewall, so it is not in Azure's list of resources and the general cleanup cannot see it.
        sub = az_option(tokens, "--subscription")
        undo = ["network", "nsg", "rule", "delete", "-g", rg, "--nsg-name", az_option(tokens, "--nsg-name"), "-n", name, *(["--subscription", sub] if sub else [])]
        return REVERSIBLE, {"tool": "az.call", "args": {"command": "az " + " ".join(shlex.quote(t) for t in undo)}}, ""
    if verb == "create":
        long = group in _AZ_LONG
        waits = f"Azure to finish creating {' '.join(group)} {name}".strip() if (long or "--no-wait" in tokens) else ""
        undo = {"tool": "az.cleanup", "args": {"kind": "group" if group == ("group",) else "vm" if group == ("vm",) else "created", "name": name, "resource_group": rg, "tag": tag, "of": " ".join(group)}}
        return (ASYNC if waits else REVERSIBLE), undo, waits
    if verb in {"start", "stop", "deallocate"} and group in {("vm",), ("vmss",), ("webapp",), ("functionapp",), ("aks",)}:
        back = {"start": "stop" if group != ("vm",) else "deallocate", "stop": "start", "deallocate": "start"}[verb]
        keep = [t for t in tokens[len(words):] if t != "--no-wait"]
        return ASYNC, {"tool": "az.call", "args": {"command": "az " + " ".join(shlex.quote(t) for t in list(group) + [back] + keep)}}, f"Azure to finish the {verb} of {name}"
    return IRREVERSIBLE, {}, ""


# AWS -------------------------------------------------------------------------------------------------------

def _aws_undo(args: dict[str, str]) -> tuple[str, dict[str, Any], str]:
    from app.connectors.aws import undo_for

    from app.decide.planner import _json_args

    rev, undo, waits = undo_for(str(args.get("service") or ""), str(args.get("operation") or ""), _json_args(args.get("params")), str(args.get("region") or ""))
    return rev, undo, waits


# Every tool -----------------------------------------------------------------------------------------------

def derive_undo(tool: str, args: dict[str, str], job: str = "") -> tuple[str, dict[str, Any], str]:
    """(reversibility, undo step or {}, what an abort waits for) for one write step."""
    action = str(args.get("action") or "").lower()
    if tool == "nginx.site":
        if action in {"", "add"}:
            return REVERSIBLE, {"tool": "nginx.site", "args": {"machine": args.get("machine", ""), "domain": args.get("domain", ""), "conf_path": args.get("conf_path", ""), "action": "remove"}}, ""
        return IRREVERSIBLE, {}, ""
    if tool == "vm.cron":
        if action in {"", "install"}:
            return REVERSIBLE, {"tool": "vm.cron", "args": {"machine": args.get("machine", ""), "name": args.get("name", ""), "user": args.get("user", ""), "action": "remove"}}, ""
        return IRREVERSIBLE, {}, ""
    if tool in {"vm.write_file", "vm.edit_file"}:
        return REVERSIBLE, {"tool": "vm.write_file", "args": {"machine": args.get("machine", ""), "path": args.get("path", ""), "action": "restore"}}, ""
    if tool == "vm.certbot":
        if action in {"", "issue"}:
            return ASYNC, {"tool": "vm.certbot", "args": {"machine": args.get("machine", ""), "domain": args.get("domain", ""), "action": "delete"}}, f"Let's Encrypt to finish issuing the certificate for {args.get('domain', '')}"
        return IRREVERSIBLE, {}, ""
    if tool == "aws.route53_record":
        if action in {"", "upsert", "create"}:
            return ASYNC, {"tool": "aws.route53_record", "args": {**{k: args.get(k, "") for k in ("zone", "name", "type", "value", "ttl")}, "action": "restore"}}, f"Route 53 to finish the change to {args.get('name', '')} (INSYNC)"
        return IRREVERSIBLE, {}, ""
    if tool == "jenkins.create_job":
        return REVERSIBLE, {"tool": "jenkins.delete_job", "args": {"name": args.get("name", ""), "created_by_plan": "yes"}}, ""
    if tool == "jenkins.build":
        # A running build is stopped; a deploy that finished is not rolled back on its own.
        return ASYNC, {"tool": "jenkins.stop_build", "args": {"job": job}}, f"Jenkins to stop the build of {job}"
    if tool == "jenkins.set_tag":
        return IRREVERSIBLE, {}, ""
    if tool == "acr.promote_gold":
        # GOLD goes back to the digest it pointed to before this release. With no earlier GOLD there is nothing to restore.
        previous = str(args.get("previous_gold") or "")
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", previous):
            return IRREVERSIBLE, {}, ""
        return REVERSIBLE, {"tool": "acr.promote_gold", "args": {"service": args.get("service", ""), "repo": args.get("repo", ""), "digest": previous, "source_tag": "previous GOLD"}}, ""
    if tool == "az.call":
        return _az_undo(args)
    if tool == "aws.call":
        return _aws_undo(args)
    if tool == "vm.containers" and action in {"stop"}:
        return REVERSIBLE, {"tool": "vm.containers", "args": {**{k: v for k, v in args.items() if not k.startswith("_")}, "action": "start"}}, ""
    if tool == "vm.containers" and action in {"start"}:
        return REVERSIBLE, {"tool": "vm.containers", "args": {**{k: v for k, v in args.items() if not k.startswith("_")}, "action": "stop"}}, ""
    return IRREVERSIBLE, {}, ""


def _planner_undo(tool: str, args: dict[str, str]) -> dict[str, Any]:
    """The planner's own undo (args["undo"]), used only where nothing can be derived. Checked like a step."""
    text = str(args.get("undo") or "").strip()
    if not text:
        return {}
    if tool == "vm.ssh":
        from app.decide.planner import ssh_tier

        if ssh_tier(text)[0] == "T3":
            return {}
        return {"tool": "vm.ssh", "args": {"machine": args.get("machine", ""), "command": text}}
    if tool == "az.call":
        if az_tier(text)[0] == "T3":
            return {}
        return {"tool": "az.call", "args": {"command": text if text.startswith("az ") else f"az {text}"}}
    if tool == "aws.call":
        try:
            body = json.loads(text)
        except ValueError:
            return {}
        from app.connectors.aws import tier

        if not isinstance(body, dict) or tier(str(body.get("service") or args.get("service") or ""), str(body.get("operation") or ""), body.get("params") or {})[0] == "T3":
            return {}
        return {"tool": "aws.call", "args": {"service": str(body.get("service") or args.get("service") or ""), "operation": str(body.get("operation") or ""), "params": json.dumps(body.get("params") or {}, sort_keys=True), "region": args.get("region", "")}}
    return {}


def enrich_step(step: dict[str, Any]) -> dict[str, Any]:
    """Add _rev, _undo and _async to a write step (idempotent). Reads are returned as they are."""
    args = dict(step.get("args") or {})
    tool = str(step.get("tool") or "")
    if tool == "az.call" and step.get("tier") in {"T1", "T2"}:
        tagged, _ = az_with_tag(str(args.get("command") or ""))
        args["command"] = tagged
    if step.get("tier", "T0") == "T0":
        step["args"] = args
        return step
    rev, undo, waits = derive_undo(tool, args, str(step.get("job") or ""))
    if not undo:
        undo = _planner_undo(tool, args)
        if undo:
            rev = REVERSIBLE
    args["_rev"] = rev if undo or rev == IRREVERSIBLE else IRREVERSIBLE
    args["_undo"] = json.dumps(undo, sort_keys=True) if undo else ""
    args["_async"] = waits if undo else ""
    step["args"] = args
    return step


def enrich_steps(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [enrich_step(dict(s)) for s in steps]


def plan_confidence(steps: list[dict[str, Any]], base: int = 100) -> int:
    values = [int(s.get("confidence") or 100) for s in steps] + [int(base)]
    return min(values) if values else 100


def has_writes(steps: list[dict[str, Any]]) -> bool:
    return any(s.get("tier", "T0") != "T0" for s in steps)


def review_items(steps: list[dict[str, Any]], threshold: Optional[int] = None) -> list[dict[str, Any]]:
    """The parts of a plan the person should look at before it goes for approval."""
    limit = review_threshold() if threshold is None else threshold
    rows = []
    for s in steps:
        conf = int(s.get("confidence") or 100)
        if conf < limit:
            rows.append({"step": s.get("id"), "tool": s.get("tool"), "confidence": conf, "reason": str((s.get("args") or {}).get("_unsure") or "The planner inferred this step.")})
    return rows


def needs_review(steps: list[dict[str, Any]], confidence: int) -> bool:
    if not steps:
        return False
    if not has_writes(steps) and not review_reads():
        return False
    return confidence < review_threshold()


def undo_of(step: dict[str, Any]) -> dict[str, Any]:
    raw = str((step.get("args") or {}).get("_undo") or "")
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}
