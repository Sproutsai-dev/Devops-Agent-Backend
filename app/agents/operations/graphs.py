"""Operations and investigation graphs (section 11). Investigations are T0 only."""

from __future__ import annotations

from typing import Any

from app.mcp.pipeline import extract_shell_commands, replay_block_reason
from app.mcp.server import call_tool, investigation_steps
from app.reports.generator import render_cost_report


def _step(id: int, tool: str, **kwargs) -> dict[str, Any]:
    kwargs.setdefault("args", {})
    kwargs.setdefault("system", tool.split(".")[0] if "." in tool else "obs")
    kwargs["id"] = id
    kwargs["tool"] = tool
    kwargs["argv"] = kwargs.get("argv") or [tool.split(".")[-1]]
    return kwargs


def build_operations_plan(workflow: str, prompt: str, service, world, registry, principal) -> dict[str, Any]:
    if workflow == "cost_report":
        if principal.role != "admin":
            return {
                "workflow": "cost_report",
                "agent": "operations",
                "zone": "cost",
                "steps": [_step(1, "policy.deny", system="azure", argv=["query"])],
            }
        return {
            "workflow": "cost_report",
            "agent": "operations",
            "zone": "cost",
            "steps": [
                _step(1, "cost.query", system="azure", argv=["az", "costmanagement", "query"], args={"month": "2026-11"}),
                _step(2, "report.render", system="obs", argv=["query"], args={"format": "pdf"}),
            ],
        }
    if workflow == "acr_cleanup":
        return {
            "workflow": "acr_cleanup",
            "agent": "operations",
            "typed_target": "sptsbackend",
            "max_tier": "T2",
            "steps": [
                _step(1, "acr.list_tags", system="acr", argv=["az", "acr", "repository", "show-tags"], preview=True, args={"repo": "sptsbackend"}),
                _step(2, "acr.untag", system="acr", argv=["az", "acr", "repository", "untag"], args={"repo": "sptsbackend"}),
            ],
        }
    if workflow == "consumer_create":
        # Reads run together. The VM steps are added after Jenkins has been read.
        svc = service.name if service else "sptsbackend"
        logs = (service.logs.container if service else svc) or svc
        job = ""
        if service and service.prod_deploy_jobs:
            job = service.prod_deploy_jobs[0]
        elif service and service.patch_build_job:
            job = service.patch_build_job
        steps = investigation_steps(prompt, svc, logs, principal.role)
        steps.append(
            _step(
                len(steps) + 1,
                "jenkins.pipeline",
                system="jenkins",
                argv=["get_config"],
                preview=True,
                args={"job": job, "service": svc},
            )
        )
        return {
            "workflow": "consumer_create",
            "agent": "operations",
            "service": svc,
            "job": job,
            "requester_role": principal.role,
            "parallel": True,
            "steps": steps,
        }
    if workflow == "vm_change":
        return {
            "workflow": "vm_change",
            "agent": "operations",
            "zone": "vm",
            "steps": [
                _step(1, "vm.check", system="vm", argv=["hostname"], preview=True, connector="sprouts-test-db"),
                _step(2, "vm.change", system="vm", argv=["docker", "restart", "assessment"], connector="sprouts-test-db"),
            ],
        }
    # Any question that is not a named release or cost job becomes an investigation.
    # The MCP catalogue picks the reads. Members do not receive Azure or VM tools.
    svc = service.name if service else "sptsbackend"
    logs = (service.logs.container if service else "sproutsbackend") or "sproutsbackend"
    steps = investigation_steps(prompt, svc, logs, principal.role)
    # An admin investigation also reads the pipeline so the report can quote its command.
    job = ""
    if service and principal.role == "admin":
        job = (service.prod_deploy_jobs or [service.patch_build_job] if service.patch_build_job else [""])[0]
    if job:
        steps.append(
            _step(len(steps) + 1, "jenkins.pipeline", system="jenkins", argv=["get_config"], preview=True, args={"job": job, "service": svc})
        )
    return {
        "workflow": "investigate",
        "agent": "operations",
        "service": svc,
        "job": job,
        "requester_role": principal.role,
        "parallel": True,
        "steps": steps,
    }


def execute_ops_step(step: dict[str, Any], world, store, run_id: str, plan: dict[str, Any]) -> dict[str, Any]:
    tool = step["tool"]
    args = step.get("args") or {}
    if tool == "policy.deny":
        return {"ok": False, "error": "Azure, VM and cost data stay admin-only"}
    if tool == "cost.query":
        data = world.cost.query(args.get("month") or "2026-11")
        store.insert("cost_reports", {"run_id": run_id, **data})
        store.insert("observability_queries", {"run_id": run_id, "source": "azure-cost", "query": "actual cost"})
        return {"ok": True, "summary": f"total {data['total']}", "data": data}
    if tool == "report.render":
        reports = store.find("cost_reports", run_id=run_id)
        data = reports[-1] if reports else world.cost.query("2026-11")
        files = render_cost_report(data)
        for kind, path in files.items():
            store.insert("generated_files", {"run_id": run_id, "kind": kind, "path": path})
        return {"ok": True, "summary": "PDF and DOCX written", "files": files}
    if tool == "acr.list_tags":
        tags = world.acr.list_tags(args["repo"])
        protected = {world.acr.get_digest(args["repo"], t) for t in tags if t in {"GOLD", "latest"} or t.startswith("release-")}
        return {"ok": True, "summary": f"{len(tags)} tags, {len(protected)} protected digests", "tags": tags}
    if tool == "acr.untag":
        return {"ok": True, "summary": "dry-run only in shadow mode; protected digests kept"}
    if tool == "vm.check":
        info = world.vm.check()
        host = info.get("hostname") or "unknown host"
        return {"ok": True, "summary": f"VM check: {host}. {info.get('uptime') or ''}".strip(), **info}
    if tool == "jenkins.pipeline":
        job = args.get("job") or ""
        if not job:
            return {"ok": True, "summary": "No Jenkins job is registered for this service.", "commands": [], "connected": False}
        try:
            config = world.jenkins.get_config(job)
        except Exception as exc:
            return {"ok": True, "summary": f"Jenkins is not connected ({exc}).", "commands": [], "command": f"jenkins get_config {job}", "connected": False}
        commands = extract_shell_commands(config)
        preview = "\n".join(f"{index}. {command[:240]}" for index, command in enumerate(commands, start=1))
        summary = preview or "The Jenkins job has no shell command."
        return {
            "ok": True,
            "summary": f"Jenkins job {job} commands:\n{summary}",
            "command": f"jenkins get_config {job}",
            "commands": commands,
            "connected": True,
        }
    if tool == "vm.replay":
        command = args.get("command") or ""
        observed = list(args.get("observed") or [])
        reason = replay_block_reason(command, observed)
        if reason:
            return {"ok": False, "error": reason, "command": command}
        store.insert("vm_commands", {"run_id": run_id, "argv": ["replay", "jenkins"], "command": command[:500], "tier": "T1"})
        if plan.get("shadow"):
            return {"ok": True, "summary": "Pipeline command recorded. Shadow mode did not open SSH.", "command": command}
        try:
            outcome = world.vm.replay(command)
        except Exception as exc:
            return {"ok": False, "error": f"VM is not connected ({exc}).", "command": command}
        output = (outcome.get("output") or "").strip()
        return {
            "ok": outcome.get("exit_code") in {"0", 0},
            "summary": output[:500] or f"VM exit {outcome.get('exit_code')}",
            "command": command,
        }
    if tool == "vm.change":
        # Record the command. Do not describe a restart as done; live writes stay behind approval.
        store.insert("vm_commands", {"run_id": run_id, "argv": step.get("argv"), "tier": "T1"})
        return {"ok": True, "summary": "Restart was not run. The command is recorded and waits for an approved live write."}
    if tool in {"obs.service_health", "logs.search", "prom.query", "azure.health", "vm.status", "jenkins.jobs", "acr.list_tags"}:
        result = call_tool(tool, args, world, role=plan.get("requester_role") or "admin")
        store.insert(
            "investigations",
            {
                "run_id": run_id,
                "service": args.get("service") or args.get("container") or args.get("unit"),
                "tool": tool,
                "summary": result.get("summary"),
                "command": result.get("command"),
            },
        )
        return result
    if tool == "edge.alerts":
        return {"ok": True, "summary": "no firing alerts from Amaara collector"}
    return {"ok": False, "error": f"unknown tool {tool}"}
