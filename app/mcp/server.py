"""Model Context Protocol tool catalogue for the operations agent.

The model, or the keyword planner, may choose any tool in this list. A tool
runs only after its arguments match the schema. Writes are not in the list:
a restart, a deploy, or a delete still goes through an approved plan.
"""

from __future__ import annotations

import re
from typing import Any

from app.connectors.live import azure_resource_health, live_health
from app.decide.logtime import DEFAULT_LOG_MINUTES, MAX_LOG_MINUTES, minutes_named

# A service, container, unit, or repo name. Rejects shell metacharacters.
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,80}$")

# Read tools a member may run. Admin tools are added in list_tools.
_MEMBER = {"obs.service_health", "logs.search", "prom.query"}
_ADMIN = _MEMBER | {"azure.health", "vm.status", "jenkins.jobs", "acr.list_tags", "cost.query"}


def _schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


def catalogue() -> list[dict[str, Any]]:
    """Every tool the agent is allowed to call, in MCP tool shape."""
    name = {"type": "string", "description": "Service, container, unit, or repository name."}
    return [
        {
            "name": "obs.service_health",
            "description": "Read Prometheus up for one service. Missing scrape is unmonitored, not a guessed status.",
            "inputSchema": _schema({"service": name}, ["service"]),
            "tier": "T0",
        },
        {
            "name": "logs.search",
            "description": "Read Loki lines for one container label, for the last minutes given (30 when none).",
            "inputSchema": _schema({"container": name, "minutes": {"type": "string", "description": "How far back to read, in minutes."}}, ["container"]),
            "tier": "T0",
        },
        {
            "name": "prom.query",
            "description": "Read the Prometheus request rate for one service.",
            "inputSchema": _schema({"service": name}, ["service"]),
            "tier": "T0",
        },
        {
            "name": "azure.health",
            "description": "Read Azure resource health for the configured subscription. Admin only.",
            "inputSchema": _schema({}, []),
            "tier": "T0",
        },
        {
            "name": "vm.status",
            "description": "Read systemctl, docker ps, and the last journal lines for one unit. Admin only. No other command is accepted.",
            "inputSchema": _schema({"unit": name}, ["unit"]),
            "tier": "T0",
        },
        {
            "name": "jenkins.jobs",
            "description": "List Jenkins jobs in one view. Admin only.",
            "inputSchema": _schema({"view": {"type": "string"}}, ["view"]),
            "tier": "T0",
        },
        {
            "name": "acr.list_tags",
            "description": "List tags in one Azure Container Registry repository. Admin only.",
            "inputSchema": _schema({"repo": name}, ["repo"]),
            "tier": "T0",
        },
        {
            "name": "cost.query",
            "description": "Read Azure cost for one YYYY-MM month. Admin only.",
            "inputSchema": _schema({"month": {"type": "string"}}, ["month"]),
            "tier": "T0",
        },
    ]


def list_tools(role: str) -> list[dict[str, Any]]:
    """Tools this role may see. The schema is what an MCP client advertises."""
    allowed = _ADMIN if role == "admin" else _MEMBER
    visible = []
    for tool in catalogue():
        if tool["name"] not in allowed:
            continue
        visible.append(
            {
                "name": tool["name"],
                "description": tool["description"],
                "inputSchema": tool["inputSchema"],
            }
        )
    return visible


def _clean(value: Any, label: str) -> str:
    text = str(value or "").strip()
    if not _NAME.fullmatch(text):
        raise ValueError(f"{label} is not a safe name")
    return text


def _miss(command: str, detail: str) -> dict[str, Any]:
    # A missing source is a result. The investigation continues with the other tools.
    return {"ok": True, "summary": detail, "command": command, "connected": False}


def call_tool(name: str, arguments: dict[str, Any] | None, world: Any, *, role: str) -> dict[str, Any]:
    """Run one catalogue tool. Unknown names and bad arguments do not run anything."""
    arguments = arguments or {}
    allowed = {tool["name"] for tool in list_tools(role)}
    if name not in allowed:
        return {"ok": False, "summary": f"{name} is not available for this role", "command": name, "isError": True}

    try:
        if name == "obs.service_health":
            service = _clean(arguments.get("service"), "service")
            command = "prometheus query up"
            try:
                rows = live_health()
            except Exception as exc:
                return _miss(command, f"Prometheus is not connected ({exc}). {service} is unmonitored.")
            match = next((row for row in rows if row.get("name") == service), None)
            status = match.get("status") if match else "unmonitored"
            return {"ok": True, "summary": f"Health endpoint: {service} is {status}.", "command": command, "connected": bool(match)}

        if name == "logs.search":
            container = _clean(arguments.get("container"), "container")
            minutes = max(1, min(MAX_LOG_MINUTES, int(str(arguments.get("minutes") or DEFAULT_LOG_MINUTES))))
            command = f'grafana logs query {{container matching {container}}} over the last {minutes} minutes'
            try:
                logs = world.obs.logs("sprouts", container, f"{minutes}m")
            except Exception as exc:
                return _miss(command, f"Loki is not connected ({exc}).")
            samples = logs.get("samples") or []
            patterns = logs.get("patterns") or []
            return {
                "ok": True,
                "summary": f"Grafana logs returned {len(samples)} lines for {container} in the last {minutes} minutes.",
                "command": command,
                "connected": True,
                "samples": samples[:5],
            }

        if name == "prom.query":
            service = _clean(arguments.get("service"), "service")
            command = f"prometheus query container cpu and memory for {service}"
            try:
                reading = world.obs.query(service)
            except Exception as exc:
                return _miss(command, f"Prometheus metrics are not connected ({exc}).")
            return {
                "ok": True,
                "summary": f"Prometheus reading for {service}: CPU {reading.get('cpu')}, memory {reading.get('memory')}.",
                "command": command,
                "connected": True,
            }

        if name == "azure.health":
            command = "azure GET resource health for the configured subscription"
            try:
                text = azure_resource_health()
            except Exception as exc:
                return _miss(command, f"Azure is not connected ({exc}).")
            return {"ok": True, "summary": text, "command": command, "connected": True}

        if name == "vm.status":
            unit = _clean(arguments.get("unit"), "unit")
            try:
                status = world.vm.status(unit, str(arguments.get("machine") or ""))
            except Exception as exc:
                command = f"ssh status {unit}"
                return _miss(command, f"VM is not connected ({exc}).")
            command = status.get("command") or f"ssh status {unit}"
            output = (status.get("output") or "").strip()
            summary = output or f"VM returned no output for {unit}."
            return {"ok": True, "summary": summary[:500], "command": command, "connected": command != "fixture"}

        if name == "jenkins.jobs":
            view = str(arguments.get("view") or "").strip()
            if not view or len(view) > 80:
                raise ValueError("view is required")
            command = f"jenkins list jobs {view}"
            try:
                jobs = world.jenkins.list_jobs(view)
            except Exception as exc:
                return _miss(command, f"Jenkins is not connected ({exc}).")
            preview = ", ".join(jobs[:12]) or "(none)"
            return {"ok": True, "summary": f"Jenkins view {view}: {preview}", "command": command, "connected": True}

        if name == "acr.list_tags":
            repo = _clean(arguments.get("repo"), "repo")
            command = f"acr list tags {repo}"
            try:
                tags = world.acr.list_tags(repo)
            except Exception as exc:
                return _miss(command, f"ACR is not connected ({exc}).")
            preview = ", ".join(tags[:12]) or "(none)"
            return {"ok": True, "summary": f"Tags for {repo}: {preview}", "command": command, "connected": True}

        if name == "cost.query":
            month = str(arguments.get("month") or "").strip()
            if not re.fullmatch(r"\d{4}-\d{2}", month):
                raise ValueError("month must be YYYY-MM")
            command = f"azure cost {month}"
            try:
                data = world.cost.query(month)
            except Exception as exc:
                return _miss(command, f"Azure cost is not connected ({exc}).")
            return {"ok": True, "summary": f"Azure cost {month}: {data.get('total')}", "command": command, "connected": True, "data": data}
    except ValueError as exc:
        return {"ok": False, "summary": str(exc), "command": name, "isError": True}

    return {"ok": False, "summary": f"unknown tool {name}", "command": name, "isError": True}


def investigation_steps(prompt: str, service: str, container: str, role: str) -> list[dict[str, Any]]:
    """Choose read tools for any question. The choice is the catalogue, not a free command."""
    text = prompt.lower()
    names = [tool["name"] for tool in list_tools(role)]
    chosen: list[tuple[str, dict[str, str]]] = []

    # Every investigation starts with the three readings that explain a service.
    # Every investigation of a named service starts with the three readings that explain it.
    if service and "obs.service_health" in names:
        chosen.append(("obs.service_health", {"service": service}))
    if (container or service) and "logs.search" in names:
        asked = minutes_named(prompt)
        chosen.append(("logs.search", {"container": container or service, **({"minutes": str(asked)} if asked else {})}))
    if service and "prom.query" in names:
        chosen.append(("prom.query", {"service": service}))

    # Extra sources when the question names them, and for an admin who can read them.
    if "azure.health" in names and any(word in text for word in ("azure", "subscription", "resource", "slow", "down", "error", "why")):
        chosen.append(("azure.health", {}))
    if service and "vm.status" in names and any(word in text for word in ("vm", "restart", "down", "slow", "running", "why", "host")):
        chosen.append(("vm.status", {"unit": service}))
    if "jenkins.jobs" in names and any(word in text for word in ("jenkins", "pipeline", "job", "build")):
        chosen.append(("jenkins.jobs", {"view": "production"}))
    if service and "acr.list_tags" in names and any(word in text for word in ("image", "tag", "acr", "registry", "gold")):
        chosen.append(("acr.list_tags", {"repo": service}))
    if "cost.query" in names and "cost" in text:
        chosen.append(("cost.query", {"month": "2026-11"}))

    steps = []
    for index, (tool, args) in enumerate(chosen, start=1):
        steps.append(
            {
                "id": index,
                "tool": tool,
                "system": "vm" if tool.startswith("vm.") else "azure" if tool.startswith("azure") or tool.startswith("cost") or tool.startswith("acr") else "obs",
                "argv": [tool],
                "args": args,
                "preview": True,
            }
        )
    return steps


def handle(method: str, params: dict[str, Any] | None, world: Any, *, role: str) -> dict[str, Any]:
    """One MCP JSON-RPC method. initialize, tools/list, and tools/call are the supported set."""
    params = params or {}
    if method == "initialize":
        return {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "sprouts-ops", "version": "0.1.0"},
        }
    if method == "tools/list":
        return {"tools": list_tools(role)}
    if method == "tools/call":
        result = call_tool(str(params.get("name") or ""), params.get("arguments") or {}, world, role=role)
        text = result.get("summary") or ""
        return {
            "content": [{"type": "text", "text": text}],
            "isError": not result.get("ok"),
            **result,
        }
    raise KeyError(method)
