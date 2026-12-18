"""Every tool the planner may put in a plan: typed args, what it returns, when to use it.

The tier is never the model's call: tier_of() and ssh_tier() set it in code after the plan is drafted.
"""

from __future__ import annotations

from typing import Any

CATALOG: dict[str, dict[str, Any]] = {
    "azure.cost_review": {
        "args": {"days": "int, default 90", "group": "optional Azure resource group"},
        "required": [],
        "returns": "Inventory, Cost Management actual cost by resource, retail prices, host CPU and memory p95, savings with a PDF.",
        "use": "Cost reduction, savings, right-sizing, an estimate built from cost plus usage.",
    },
    "azure.health": {
        "args": {"group": "optional Azure resource group"},
        "required": [],
        "returns": "Every Azure resource (name, type, group, location) and its resource health.",
        "use": "List or check Azure resources and services, inventory, what exists in the subscription.",
    },
    "cost.query": {
        "args": {},
        "required": [],
        "returns": "This month's Azure cost so far by service.",
        "use": "How much is Azure costing this month. Not for savings (use azure.cost_review).",
    },
    "prom.query": {
        "args": {"service": "service name", "container": "container label", "instances": "optional comma list of Prometheus hosts"},
        "required": ["service"],
        "returns": "Container CPU, memory and network, plus host CPU, memory and disk, per host.",
        "use": "Slow, latency, CPU, memory, load for one service. Narrow instances to the host the person named.",
    },
    "obs.service_health": {
        "args": {"service": "service name, or all"},
        "required": ["service"],
        "returns": "Up/down per service from the Service health board.",
        "use": "Is it up, health, status.",
    },
    "logs.search": {
        "args": {"service": "service name", "container": "Loki container label", "query": "optional text filter such as error", "question": "the person's words"},
        "required": ["service", "container"],
        "returns": "Log lines from Loki for the time the person named (default 3 hours) and what they show.",
        "use": "Errors, exceptions, logs. Only for a service whose Loki container exists (loki_logs true or a registry loki label).",
    },
    "jenkins.query": {
        "args": {"job": "Jenkins job path", "build": "optional build number"},
        "required": ["job"],
        "returns": "A build's console, result and failing stage.",
        "use": "Why did a build or pipeline fail, read a build.",
    },
    "vm.status": {
        "args": {"machine": "machine id", "service": "service or unit name"},
        "required": ["machine", "service"],
        "returns": "systemctl is-active, docker ps and the last journal lines for that service on that server.",
        "use": "Is a service running on a server.",
    },
    "vm.ssh": {
        "args": {"machine": "machine id", "command": "one shell command; reads only unless the person asked for a change"},
        "required": ["machine", "command"],
        "returns": "The command's output from that server.",
        "use": "Disk, memory, uptime, docker ps, ports or any command on a named server. Keyless machines sign in through Tailscale SSH.",
    },
    "vm.inspect": {
        "args": {"machine": "machine id", "service": "container name"},
        "required": ["machine", "service"],
        "returns": "docker ps and docker inspect for that container (no environment values).",
        "use": "How a container is configured.",
    },
    "vm.containers": {
        "args": {"machine": "machine id", "action": "start | stop | restart", "targets": "container names joined with ||", "service": "service name"},
        "required": ["machine", "action", "targets"],
        "returns": "The docker command's result. A write: an admin approves a member's request.",
        "use": "Only when the person asks to start, stop or restart containers.",
    },
    "edge.instruct": {
        "args": {"host": "machine id", "action": "investigate", "unit": "optional service"},
        "required": ["host"],
        "returns": "The sub-agent's report from that server.",
        "use": "Ask the sub-agent on a server.",
    },
    "report.answer": {
        "args": {"answer": "the full answer in plain sentences, with the arithmetic shown", "sources": "which earlier turns or figures it uses"},
        "required": ["answer"],
        "returns": "The answer itself. Nothing is read or run.",
        "use": "A follow-up answered from figures already in this chat (an estimate after the recommended savings, a total, a comparison). Do not re-run a review whose figures are in the chat.",
    },
}

# The intent each tool belongs to, used to check a plan the planner drafted.
PLANNER_TOOLS_BY_INTENT: dict[str, frozenset[str]] = {
    "cost_review": frozenset({"azure.cost_review"}),
    "azure": frozenset({"azure.health"}),
    "cost": frozenset({"cost.query"}),
    "metrics": frozenset({"prom.query", "obs.service_health"}),
    "health": frozenset({"obs.service_health", "prom.query"}),
    "logs": frozenset({"logs.search", "prom.query"}),
    "jenkins_read": frozenset({"jenkins.query"}),
    "ssh": frozenset({"vm.ssh", "vm.status", "vm.inspect"}),
    "containers": frozenset({"vm.containers", "vm.status"}),
    "operate": frozenset({"vm.ssh", "vm.status", "vm.inspect", "vm.containers"}),
    "edge": frozenset({"edge.instruct"}),
    "answer": frozenset({"report.answer"}),
}


def catalog_prompt() -> str:
    rows = []
    for name, spec in CATALOG.items():
        args = ", ".join(f"{k}: {v}" for k, v in spec["args"].items()) or "none"
        rows.append(f"- {name}({args}). Required: {', '.join(spec['required']) or 'none'}. Returns: {spec['returns']} Use: {spec['use']}")
    intents = "; ".join(f"{k}: {', '.join(sorted(v))}" for k, v in PLANNER_TOOLS_BY_INTENT.items())
    return "Tools:\n" + "\n".join(rows) + f"\nTools allowed per intent: {intents}."
