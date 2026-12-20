"""Read-only evidence tools for the agent loop, as LangChain tools.

Each tool asks the console to run one T0 step and returns its text. None of them can write:
the console's internal execute route refuses a write that was not authorized by a run gate.
"""

from __future__ import annotations

import json
import os
from typing import Any, Callable, Optional, Protocol

import httpx
from langchain_core.tools import BaseTool, tool


class Executor(Protocol):
    def __call__(self, step: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]: ...


class ConsoleExecutor:
    """Runs one step through the console's internal execute route, which holds the connectors."""

    def __init__(self, base: Optional[str] = None, token: Optional[str] = None, timeout: float = 300.0) -> None:
        self.base = (base or os.environ.get("CONSOLE_INTERNAL_URL") or os.environ.get("CONSOLE_URL") or "http://127.0.0.1:3847").rstrip("/")
        self.token = token if token is not None else os.environ.get("OPS_INTERNAL_TOKEN", "")
        self.timeout = timeout

    def __call__(self, step: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        if not self.token:
            return {"ok": False, "summary": "", "error": {"class": "config", "message": "OPS_INTERNAL_TOKEN is not set, so the fix loop cannot run steps."}}
        try:
            with httpx.Client(timeout=self.timeout) as client:
                res = client.post(
                    f"{self.base}/api/v1/internal/execute",
                    headers={"x-ops-token": self.token, "content-type": "application/json"},
                    content=json.dumps({"step": step, "context": context}),
                )
        except Exception as exc:
            return {"ok": False, "summary": "", "error": {"class": "unreachable", "message": f"The console did not answer: {type(exc).__name__}"}}
        if res.status_code >= 400:
            return {"ok": False, "summary": "", "error": {"class": "refused", "message": f"The console refused the step ({res.status_code}): {res.text[:300]}"}}
        return res.json()


def evidence_tools(execute: Executor, context: dict[str, Any]) -> dict[str, BaseTool]:
    """The read tools bound to one remediation."""

    def run(step: dict[str, Any]) -> str:
        result = execute({"tier": "T0", **step}, context)
        if result.get("ok"):
            return str(result.get("summary") or "")[:6000]
        err = result.get("error") or {}
        return f"[read failed: {err.get('class', 'error')}] {err.get('message') or result.get('summary') or ''}"[:2000]

    @tool
    def read_logs(service: str, query: str = "error") -> str:
        """Recent log lines for a registry service from its Loki labels."""
        return run({"tool": "logs.search", "args": {"service": service, "query": query}})

    @tool
    def jenkins_console(job: str, build: str = "") -> str:
        """The console text and result of a Jenkins build. Reads only."""
        return run({"tool": "jenkins.query", "job": job, "args": {"build": build}})

    @tool
    def vm_status(machine: str, service: str = "") -> str:
        """Container and unit status on a server: docker ps, systemctl, journal tail."""
        return run({"tool": "vm.status", "args": {"machine": machine, "service": service}})

    @tool
    def vm_read(machine: str, command: str) -> str:
        """One read-only shell command on a server, such as df -h or docker logs NAME --tail 100."""
        from app.decide.planner import ssh_tier

        tier, why = ssh_tier(command)
        if tier != "T0":
            return f"[refused: not a read ({why})]"
        return run({"tool": "vm.ssh", "args": {"machine": machine, "command": command}})

    @tool
    def azure_health(group: str = "") -> str:
        """Azure resource health for one resource group, or the subscription when empty."""
        return run({"tool": "azure.health", "args": {"group": group}})

    @tool
    def service_metrics(service: str) -> str:
        """CPU, memory and restarts for a service's container from Prometheus."""
        return run({"tool": "prom.query", "args": {"service": service}})

    return {t.name: t for t in (read_logs, jenkins_console, vm_status, vm_read, azure_health, service_metrics)}


ToolFactory = Callable[[Executor, dict[str, Any]], dict[str, BaseTool]]
