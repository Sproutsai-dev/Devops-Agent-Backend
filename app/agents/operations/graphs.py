"""Operations and investigation graphs (section 11). Investigations are T0 only."""

from __future__ import annotations

import re
from typing import Any

from app.fleet.machines import choose_job, select_machine
from app.mcp.pipeline import extract_shell_commands, replay_block_reason
from app.mcp.server import call_tool, investigation_steps
from app.reports.generator import render_cost_report


def _job_mentions(job: str, service) -> bool:
    """True when the Jenkins job name contains this service. The word consumer alone is too broad."""
    labels = [service.name, *(getattr(service, "aliases", None) or [])]
    compact = re.sub(r"[^a-z0-9]", "", job.lower())
    for label in labels:
        whole = re.sub(r"[^a-z0-9]", "", (label or "").lower())
        if len(whole) >= 4 and whole in compact:
            return True
    return False


def _step(id: int, tool: str, **kwargs) -> dict[str, Any]:
    kwargs.setdefault("args", {})
    kwargs.setdefault("system", tool.split(".")[0] if "." in tool else "obs")
    kwargs["id"] = id
    kwargs["tool"] = tool
    kwargs["argv"] = kwargs.get("argv") or [tool.split(".")[-1]]
    return kwargs


def build_operations_plan(workflow: str, prompt: str, service, world, registry, principal) -> dict[str, Any]:
    if workflow == "ssh":
        machine = select_machine(prompt)
        command = ""
        lowered = prompt.lower()
        if "docker" in lowered:
            command = "docker ps"
        elif "disk" in lowered:
            command = "df -h"
        elif "cpu" in lowered or "memory" in lowered:
            command = "free -m"
        return {
            "workflow": "ssh",
            "agent": "operations",
            "service": machine["id"],
            "machine": machine["id"],
            "steps": [_step(1, "vm.ssh", system="vm", argv=["ssh"], args={"machine": machine["id"], "command": command})],
        }
    if workflow == "clarify":
        return {
            "workflow": "clarify",
            "agent": "operations",
            "service": "",
            "steps": [_step(1, "plan.hold", system="vm", argv=["ask"], args={"message": "More than one production server matches. Which one should I connect to?"})],
        }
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
        # Jenkins run commands start the consumer. The running container is used only when the job has none.
        machine = select_machine(prompt)
        svc = service.name if service else ""
        names = list(getattr(world.jenkins, "jobs", {}) or {})
        matches = [job for job in names if service and _job_mentions(job, service)]
        job = choose_job(matches, prompt) if matches else ""
        if not svc:
            message = "We couldn't find any service with the name in Jenkins. Please provide the correct service name."
            return {
                "workflow": "consumer_create",
                "agent": "operations",
                "service": svc,
                "job": "",
                "machine": machine["id"],
                "machine_pem": machine.get("pem"),
                "machine_tags": machine.get("tags") or [],
                "machine_reason": machine.get("reason"),
                "requester_role": principal.role,
                "steps": [_step(1, "plan.hold", system="jenkins", argv=["get"], preview=True, args={"message": message, "service": svc, "machine": machine["id"]})],
            }
        # No matching job: do not ask again. The container already running on this VM is the source.
        if not job:
            hints = [svc, *(service.aliases or [])]
            if service.acr_repo:
                hints.append(service.acr_repo)
            return {
                "workflow": "consumer_create",
                "agent": "operations",
                "service": svc,
                "job": "",
                "machine": machine["id"],
                "machine_pem": machine.get("pem"),
                "machine_tags": machine.get("tags") or [],
                "machine_reason": machine.get("reason"),
                "requester_role": principal.role,
                "steps": [
                    _step(1, "vm.inspect", system="vm", argv=["docker", "inspect"], preview=True, connector=machine["id"], args={"machine": machine["id"], "hints": hints}),
                ],
            }
        return {
            "workflow": "consumer_create",
            "agent": "operations",
            "service": svc,
            "job": job,
            "machine": machine["id"],
            "machine_pem": machine.get("pem"),
            "machine_tags": machine.get("tags") or [],
            "machine_reason": machine.get("reason"),
            "requester_role": principal.role,
            "steps": [
                _step(1, "jenkins.pipeline", system="jenkins", argv=["get_config"], preview=True, args={"job": job, "service": svc}),
            ],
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
    if service is None:
        # Only a service the question names by its own words; otherwise there is no service.
        from app.decide.slots import match_services
        from app.registry.schema import load_registry

        try:
            hits = match_services(prompt, registry or load_registry())
        except Exception:
            hits = []
        service = hits[0][0] if len(hits) == 1 else None
    # No service named: no service-scoped reads. A question never becomes one about sptsbackend.
    svc = service.name if service else ""
    logs = (service.logs.container if service else "") or ""
    machine = select_machine(prompt)
    steps = investigation_steps(prompt, svc, logs, principal.role)
    _stamp_machine(steps, machine)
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
        "machine": machine["id"],
        "machine_pem": machine.get("pem"),
        "machine_reason": machine.get("reason"),
        "requester_role": principal.role,
        "parallel": True,
        "steps": steps,
    }


def _stamp_machine(steps: list[dict[str, Any]], machine: dict[str, Any]) -> None:
    """VM reads in this plan SSH to the tagged machine, not the single default host."""
    for step in steps:
        if step.get("tool") != "vm.status":
            continue
        step.setdefault("args", {})["machine"] = machine["id"]
        step["connector"] = machine["id"]
        step["argv"] = ["docker", "ps"]


def _jenkins_script(world, job: str, service: str) -> tuple[str, list[str], bool]:
    """The registered job first. A job whose name contains the service is the fallback."""
    names: list[str] = []
    if job:
        names.append(job)
    token = (service or "").lower().replace("-", "").replace("_", "")
    try:
        known = list(world.jenkins.jobs)
    except Exception:
        known = []
    for name in known:
        compact = name.lower().replace("-", "").replace("_", "")
        if token and len(token) >= 3 and token in compact and name not in names:
            names.append(name)
    for name in names:
        try:
            config = world.jenkins.get_config(name)
        except Exception:
            continue
        commands = extract_shell_commands(config)
        if commands:
            return name, commands, True
    return job, [], False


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
        # Logic block: generated reports are stored in Mongo. No file is written on the server.
        stored = {}
        for kind, item in files.items():
            store.insert(
                "generated_files",
                {
                    "run_id": run_id,
                    "kind": kind,
                    "filename": item["filename"],
                    "content_type": item["content_type"],
                    "content_b64": item["content_b64"],
                },
            )
            stored[kind] = item["filename"]
        return {"ok": True, "summary": "PDF and DOCX written", "files": stored}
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
        service_name = args.get("service") or ""
        found, commands, connected = _jenkins_script(world, job, service_name)
        if not found and not job:
            return {"ok": True, "summary": "No Jenkins job is registered for this service.", "commands": [], "connected": False}
        if not commands:
            return {
                "ok": True,
                "summary": f"Jenkins has no shell command for {job or service_name}. The running container will be used.",
                "commands": [],
                "command": f"jenkins get_config {job}",
                "connected": connected,
            }
        preview = "\n".join(f"{index}. {command[:240]}" for index, command in enumerate(commands, start=1))
        return {
            "ok": True,
            "summary": f"Jenkins job {found} commands:\n{preview}",
            "command": f"jenkins get_config {found}",
            "commands": commands,
            "job": found,
            "connected": True,
        }
    if tool == "vm.inspect":
        machine_id = args.get("machine") or plan.get("machine") or ""
        hints = [str(item) for item in (args.get("hints") or []) if item]
        try:
            found = world.vm.inspect_service(machine_id, hints)
        except Exception as exc:
            return {"ok": True, "summary": f"VM inspect did not run ({exc}).", "source": "", "dest": "", "connected": False}
        found.setdefault("machine", machine_id)
        return found
    if tool == "vm.clone":
        source = args.get("source") or ""
        dest = args.get("dest") or ""
        machine_id = args.get("machine") or plan.get("machine") or ""
        # The names must be the ones the inspect step just recorded.
        observed = _observed_clone(plan)
        if (source, dest, machine_id) != observed:
            return {"ok": False, "error": "Clone does not match the container inspect from this run.", "command": dest}
        store.insert(
            "vm_commands",
            {"run_id": run_id, "argv": ["docker", "run", "--name", dest], "command": f"clone {source} -> {dest}", "tier": "T1"},
        )
        if plan.get("shadow"):
            return {"ok": True, "summary": f"Clone {source} -> {dest} on {machine_id} recorded. Shadow mode did not open SSH.", "command": f"docker run --name {dest}"}
        try:
            outcome = world.vm.clone(source, dest, machine_id)
        except Exception as exc:
            return {"ok": False, "error": f"VM is not connected ({exc}).", "command": f"docker run --name {dest}"}
        output = (outcome.get("output") or "").strip()
        return {
            "ok": outcome.get("exit_code") in {"0", 0},
            "summary": output[:500] or f"VM exit {outcome.get('exit_code')}",
            "command": f"docker run --name {dest} from {source} on {machine_id}",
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
            outcome = world.vm.replay(command, args.get("machine") or plan.get("machine") or "")
        except Exception as exc:
            return {"ok": False, "error": f"VM is not connected ({exc}).", "command": command}
        output = (outcome.get("output") or "").strip()
        return {
            "ok": outcome.get("exit_code") in {"0", 0},
            "summary": output[:500] or f"VM exit {outcome.get('exit_code')}",
            "command": command,
        }
    if tool == "plan.hold":
        return {"ok": False, "error": (args.get("message") or "We couldn't find any service with the name in Jenkins. Please provide the correct service name.")}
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


def _observed_clone(plan: dict[str, Any]) -> tuple[str, str, str]:
    """Source, destination, and machine recorded by the inspect step."""
    for step in plan.get("steps") or []:
        if step.get("tool") != "vm.inspect":
            continue
        result = step.get("result") or {}
        return (result.get("source") or "", result.get("dest") or "", result.get("machine") or plan.get("machine") or "")
    return ("", "", "")
