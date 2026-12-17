"""Checkpointed runtime: plan -> classify -> policy -> approval -> execute -> verify -> report.

LangGraph-style graphs for release workflows (section 8, 10). State lives in the store
so a restart resumes the run (section 8.4).
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from app.connectors.mocks import MockWorld
from app.llm.gateway import LLMGateway, route_prompt
from app.policy.classifier import RiskTier, classify
from app.policy.engine import PolicyDecision, PolicyEngine, Principal
from app.registry.schema import ServiceRegistry, load_registry
from app.registry.discover import next_patch_tag
from app.store.masking import mask_obj, mask_text
from app.store.memory import MemoryStore
from app.agents.release.graphs import build_release_plan, execute_step
from app.agents.operations.graphs import build_operations_plan, execute_ops_step
from app.mcp.pipeline import is_consumer_start, replay_block_reason
from app.reports.generator import build_run_report, render_cost_report


def plan_hash(plan: dict[str, Any]) -> str:
    payload = json.dumps(plan, sort_keys=True, default=str).encode()
    return "sha256:" + hashlib.sha256(payload).hexdigest()


class Runtime:
    def __init__(
        self,
        store: MemoryStore | None = None,
        world: Any = None,
        registry: ServiceRegistry | None = None,
        policy: PolicyEngine | None = None,
        llm: LLMGateway | None = None,
        shadow: bool = True,
    ) -> None:
        self.store = store or MemoryStore()
        self.world = world or MockWorld()
        self.registry = registry or load_registry()
        self.policy = policy or PolicyEngine()
        self.llm = llm or LLMGateway()
        self.shadow = shadow
        self.subscribers: list[Callable[[dict[str, Any]], None]] = []
        self._emit_lock = threading.Lock()

    def emit(self, run_id: str, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._emit_lock:
            return self._emit_unlocked(run_id, event_type, payload)

    def _emit_unlocked(self, run_id: str, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        seq = len(self.store.find("events", run_id=run_id)) + 1
        event = {
            "_id": f"{run_id}:{seq}",
            "run_id": run_id,
            "seq": seq,
            "type": event_type,
            "payload": mask_obj(payload),
            "ts": time.time(),
        }
        self.store.insert("events", event)
        for cb in self.subscribers:
            cb(event)
        return event

    def capabilities(self, principal: Principal) -> dict[str, bool]:
        admin = principal.role == "admin"
        return {
            "staging": True,
            "candidate_platform": True,
            "investigation": True,
            "logs": True,
            "health": True,
            "patch": admin,
            "production": admin,
            "azure": admin,
            "vm": admin,
            "cost": admin,
            "settings": admin,
            "agent_map": admin,
            "connections": admin,
            "kill_switch": admin,
        }

    def start_prompt(self, prompt: str, principal: Principal) -> dict[str, Any]:
        intent = route_prompt(prompt)
        workflow = intent.get("workflow") or "investigate"
        mode = intent.get("mode") or "investigation"
        service = self._resolve_service(prompt)
        run_id = self.store.next_run_id()
        conversation_id = self.store.insert(
            "conversations",
            {"prompt": mask_text(prompt), "user_id": principal.user_id},
        )
        run = {
            "_id": run_id,
            "run_id": run_id,
            "mode": mode,
            "workflow": workflow,
            "agent": intent.get("agent"),
            "zone": self._zone_for(workflow),
            "services": [service.name] if service else [],
            "prompt": mask_text(prompt),
            "requested_by": principal.user_id,
            "requester_role": principal.role,
            "state": "planned",
            "shadow": self.shadow,
            "conversation_id": conversation_id,
        }
        self.store.insert("runs", run, id_field="run_id")
        self.emit(run_id, "run.created", {"workflow": workflow, "mode": mode})
        self.store.insert(
            "messages",
            {
                "conversation_id": conversation_id,
                "run_id": run_id,
                "role": "user",
                "content": mask_text(prompt),
            },
        )

        if workflow in {
            "staging",
            "candidate_platform",
            "patch_release",
            "cherry_pick",
            "single_service_release",
            "full_production_release",
            "individual_prod_deploy",
            "rollback",
            "pipeline_create",
        }:
            plan = build_release_plan(workflow, prompt, service, self.world, self.registry)
        else:
            plan = build_operations_plan(workflow, prompt, service, self.world, self.registry, principal)

        # Classify every step in code (section 7.3).
        for step in plan["steps"]:
            step["classification"] = classify(
                step.get("argv") or [step["tool"]],
                system=step.get("system") or step["tool"].split(".")[0],
                job=step.get("job"),
            ).__dict__
            step["tier"] = step["classification"]["tier"]

        decision = self.policy.check(
            principal,
            mode=workflow if workflow in {"staging", "candidate_platform"} else mode if mode != "workflow" else workflow,
            classification=type("C", (), {"tier": RiskTier(plan.get("max_tier") or "T1")})(),
            job=plan.get("job"),
            view=plan.get("view"),
            zone=plan.get("zone"),
        )
        # Recompute max tier from classified steps.
        tiers = [RiskTier(s["tier"]) for s in plan["steps"]]
        max_tier = max(tiers, key=lambda t: ["T0", "T1", "T2", "T3"].index(t.value)) if tiers else RiskTier.T0
        plan["max_tier"] = max_tier.value
        decision = self.policy.check(
            principal,
            mode=workflow,
            classification=type("C", (), {"tier": max_tier})(),
            job=plan.get("job"),
            view=plan.get("view"),
            zone=plan.get("zone"),
        )
        if not decision.allowed:
            self.store.insert(
                "audit_events",
                {
                    "actor": principal.user_id,
                    "action": "refused",
                    "prompt": mask_text(prompt),
                    "reason": decision.reason,
                },
            )
            self.store.update("runs", run_id, {"state": "failed", "error": decision.reason})
            self.emit(run_id, "run.finished", {"state": "failed", "reason": decision.reason})
            return self.get_run(run_id)

        plan["shadow"] = self.shadow
        plan["hash"] = plan_hash(plan)
        self.store.update("runs", run_id, {"plan": plan, "state": "planned"})
        self.emit(run_id, "plan.proposed", {"plan": plan, "decision": decision.__dict__})

        # Health, logs, metrics, Jenkins, and the VM read run at the same time.
        t0_steps = [s for s in plan["steps"] if s["tier"] == "T0" and s.get("preview")]
        self._run_steps_parallel(run_id, principal, plan, t0_steps)

        # A consumer plan uses Jenkins run commands when the job has them.
        # The running container is read only when those commands are missing.
        if plan.get("workflow") == "consumer_create" and not any(step.get("tool") == "plan.hold" for step in plan["steps"]):
            added = self._append_pipeline_replays(plan)
            source_name = "jenkins" if added else ""
            if not added:
                self._ensure_container_inspect(run_id, principal, plan)
                added = self._append_container_clone(plan)
                source_name = "container" if added else ""
            if added:
                for step in plan["steps"]:
                    if step.get("classification"):
                        continue
                    step["classification"] = classify(
                        step.get("argv") or [step["tool"]],
                        system=step.get("system") or "vm",
                        job=step.get("job"),
                    ).__dict__
                    step["tier"] = step["classification"]["tier"]
                tiers = [RiskTier(s["tier"]) for s in plan["steps"]]
                max_tier = max(tiers, key=lambda t: ["T0", "T1", "T2", "T3"].index(t.value))
                plan["max_tier"] = max_tier.value
                plan["hash"] = plan_hash(plan)
                decision = self.policy.check(
                    principal,
                    mode="consumer_create",
                    classification=type("C", (), {"tier": max_tier})(),
                    job=plan.get("job"),
                    zone="vm",
                )
                self.store.update("runs", run_id, {"plan": plan})
                self.emit(run_id, "plan.proposed", {"plan": plan, "source": source_name})
                if not decision.allowed:
                    self.store.update("runs", run_id, {"state": "failed", "error": decision.reason})
                    self.emit(run_id, "run.finished", {"state": "failed", "reason": decision.reason})
                    return self.get_run(run_id)

        # Staging deploys and the test app VM run now. The other four VMs still wait.
        writes_waiting = any(step.get("tier") not in {None, "T0"} for step in plan["steps"])
        test_app = plan.get("machine") == "sprouts-test-app"
        staging_now = workflow in {"staging", "candidate_platform"} or test_app
        # A failed read means the write is not offered for approval.
        failed_reads = [step for step in plan["steps"] if step.get("tier") == "T0" and step.get("status") == "failed"]
        if failed_reads and not staging_now:
            result = failed_reads[0].get("result") or {}
            reason = result.get("summary") or result.get("error") or "A check failed, so the change was not sent for approval."
            self.store.update("runs", run_id, {"state": "failed", "error": reason, "plan": plan})
            self.emit(run_id, "run.finished", {"state": "failed", "reason": reason})
            return self.get_run(run_id)
        if not staging_now and (writes_waiting or decision.needs_admin_approval or decision.needs_requester_confirm):
            gate = "admin" if writes_waiting or decision.needs_admin_approval else "requester"
            self.store.update("runs", run_id, {"state": "awaiting_approval", "gate": gate})
            approval_id = self.store.next_approval_id()
            self.store.insert(
                "approvals",
                {
                    "_id": approval_id,
                    "run_id": run_id,
                    "gate": gate,
                    "plan_hash": plan["hash"],
                    "needs_typed_name": decision.needs_typed_name,
                    "typed_target": plan.get("typed_target"),
                    "status": "pending",
                },
            )
            self.emit(run_id, "approval.requested", {"approval_id": approval_id, "gate": gate, "plan": plan})
            self.store.insert(
                "notifications",
                {
                    "run_id": run_id,
                    "event": "approval.requested",
                    "priority": "high",
                    "acknowledged": False,
                },
            )
            return self.get_run(run_id)

        return self._execute_remaining(run_id, principal)

    def approve(
        self,
        run_id: str,
        principal: Principal,
        *,
        plan_hash_value: str,
        typed_name: str | None = None,
        ip: str = "",
    ) -> dict[str, Any]:
        run = self.store.get("runs", run_id)
        if not run:
            raise KeyError(run_id)
        # One-shot: a finished or cancelled plan cannot execute write tools again.
        if run.get("state") != "awaiting_approval":
            raise PermissionError("already decided")
        plan = run["plan"]
        if plan["hash"] != plan_hash_value:
            raise PermissionError("plan hash mismatch: executor refuses a changed plan")
        if run.get("gate") == "admin" and principal.role != "admin":
            raise PermissionError("admin approval required")
        if plan.get("max_tier") == "T2":
            expected = plan.get("typed_target")
            if not expected or typed_name != expected:
                raise PermissionError("T2 plans require typing the target name")
        approvals = self.store.find("approvals", run_id=run_id)
        pending = next((a for a in approvals if a.get("status") == "pending"), None)
        if not pending:
            raise PermissionError("already decided")
        # Append-only: record the decision as a new document rather than mutating.
        self.store.collections["approvals"][pending["_id"]]["status"] = "decided"
        self.store.insert(
            "approvals",
            {
                "run_id": run_id,
                "gate": pending.get("gate"),
                "approved_by": principal.user_id,
                "role_at_time": principal.role,
                "decision": "approved",
                "decided_at": time.time(),
                "ip": ip,
                "plan_hash": plan_hash_value,
            },
        )
        self.emit(run_id, "approval.decided", {"decision": "approved", "by": principal.user_id})
        return self._execute_remaining(run_id, principal)

    def reject(self, run_id: str, principal: Principal) -> dict[str, Any]:
        run = self.store.get("runs", run_id)
        if not run:
            raise KeyError(run_id)
        if run.get("state") != "awaiting_approval":
            raise PermissionError("already decided")
        self.store.update("runs", run_id, {"state": "cancelled"})
        self.emit(run_id, "approval.decided", {"decision": "rejected", "by": principal.user_id})
        self.emit(run_id, "run.finished", {"state": "cancelled"})
        return self.get_run(run_id)

    def answer_question(self, question_id: str, principal: Principal, answer: str) -> dict[str, Any]:
        q = self.store.get("questions", question_id)
        if not q:
            raise KeyError(question_id)
        allowed = q.get("allowed_roles") or ["admin", "member"]
        if principal.role not in allowed:
            raise PermissionError("not allowed to answer")
        self.store.update("questions", question_id, {"answer": mask_text(answer), "answered_by": principal.user_id})
        run_id = q["run_id"]
        self.emit(run_id, "question.answered", {"question_id": question_id, "answer": answer})
        self.store.update("runs", run_id, {"state": "running"})
        return self._execute_remaining(run_id, principal)

    def _execute_remaining(self, run_id: str, principal: Principal) -> dict[str, Any]:
        run = self.store.get("runs", run_id)
        plan = run["plan"]
        self.store.update("runs", run_id, {"state": "running"})
        for step in plan["steps"]:
            if step.get("status") in {"succeeded", "skipped"}:
                continue
            if step["tier"] != "T0" and self.policy.kill_switch:
                self.store.update("runs", run_id, {"state": "paused", "error": "kill switch"})
                return self.get_run(run_id)
            result = self._run_step(run_id, principal, plan, step)
            if result.get("pause"):
                return self.get_run(run_id)
            if result.get("failed"):
                self.store.update("runs", run_id, {"state": "failed", "error": result.get("error")})
                self.emit(run_id, "run.finished", {"state": "failed"})
                return self.get_run(run_id)
        report = build_run_report(run_id, self.store)
        report_id = self.store.next_report_id()
        self.store.insert("reports", {"_id": report_id, "run_id": run_id, "body": report})
        self.store.update("runs", run_id, {"state": "succeeded", "report_id": report_id})
        self.emit(run_id, "run.finished", {"state": "succeeded", "report_id": report_id})
        self.store.insert(
            "notifications",
            {"run_id": run_id, "event": "release.finished", "priority": "high", "acknowledged": False},
        )
        return self.get_run(run_id)

    def _run_steps_parallel(self, run_id: str, principal: Principal, plan: dict[str, Any], steps: list[dict[str, Any]]) -> None:
        """Each read talks to its own resource. Writes are not passed in here."""
        if not steps:
            return
        if len(steps) == 1:
            self._run_step(run_id, principal, plan, steps[0])
            return
        workers = min(6, len(steps))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(self._run_step, run_id, principal, plan, step) for step in steps]
            for future in as_completed(futures):
                future.result()

    def _append_pipeline_replays(self, plan: dict[str, Any]) -> int:
        """Turn the shell blocks Jenkins returned into VM steps. The text is not rewritten."""
        observed: list[str] = []
        for step in plan["steps"]:
            for command in (step.get("result") or {}).get("commands") or []:
                if command not in observed:
                    observed.append(command)
        # A build or echo in the job is not a consumer start. Those plans use the running container.
        allowed = [
            command
            for command in observed
            if is_consumer_start(command) and replay_block_reason(command, observed) is None
        ]
        if not allowed:
            return 0
        next_id = max(step["id"] for step in plan["steps"]) + 1
        for command in allowed:
            plan["steps"].append(
                {
                    "id": next_id,
                    "tool": "vm.replay",
                    "system": "vm",
                    "argv": ["replay", "jenkins"],
                    "args": {"command": command, "observed": list(allowed), "machine": plan.get("machine") or ""},
                    "connector": plan.get("machine") or "",
                    "preview": False,
                }
            )
            next_id += 1
        return len(allowed)

    def _ensure_container_inspect(self, run_id: str, principal: Principal, plan: dict[str, Any]) -> None:
        """Read the live container only after Jenkins had no run command."""
        if any(step.get("tool") == "vm.inspect" for step in plan["steps"]):
            return
        next_id = max(step["id"] for step in plan["steps"]) + 1
        machine = plan.get("machine") or ""
        step = {
            "id": next_id,
            "tool": "vm.inspect",
            "system": "vm",
            "argv": ["docker", "inspect"],
            "args": {"machine": machine, "hints": [plan.get("service") or ""]},
            "connector": machine,
            "preview": True,
            "tier": "T0",
        }
        step["classification"] = classify(step["argv"], system="vm").__dict__
        step["tier"] = step["classification"]["tier"]
        plan["steps"].append(step)
        self._run_step(run_id, principal, plan, step)

    def _append_container_clone(self, plan: dict[str, Any]) -> int:
        """One docker run, named by the inspect step. Nothing is added when no container matched."""
        inspect = next((step for step in plan["steps"] if step.get("tool") == "vm.inspect"), None)
        result = (inspect or {}).get("result") or {}
        source = result.get("source") or ""
        dest = result.get("dest") or ""
        machine = result.get("machine") or plan.get("machine") or ""
        if not source or not dest or not machine:
            return 0
        next_id = max(step["id"] for step in plan["steps"]) + 1
        plan["steps"].append(
            {
                "id": next_id,
                "tool": "vm.clone",
                "system": "vm",
                "argv": ["docker", "run", "--name", dest],
                "args": {"source": source, "dest": dest, "machine": machine, "image": result.get("image") or ""},
                "connector": machine,
                "preview": False,
            }
        )
        return 1

    def _run_step(self, run_id: str, principal: Principal, plan: dict[str, Any], step: dict[str, Any]) -> dict[str, Any]:
        self.emit(run_id, "step.started", {"id": step["id"], "tool": step["tool"], "tier": step["tier"]})
        self.emit(
            run_id,
            "tool.called",
            {"tool": step["tool"], "connector": step.get("connector"), "tier": step["tier"], "args": step.get("args")},
        )
        if plan.get("agent") == "operations" or plan.get("workflow") in {
            "investigate",
            "cost_report",
            "acr_cleanup",
            "vm_change",
            "logs",
        }:
            result = execute_ops_step(step, self.world, self.store, run_id, plan)
        else:
            result = execute_step(step, self.world, self.store, run_id, plan)
        step["status"] = "succeeded" if result.get("ok") else "failed"
        step["result"] = mask_obj(result)
        if result.get("question"):
            qid = self.store.insert(
                "questions",
                {
                    "run_id": run_id,
                    "type": result["question"]["type"],
                    "text": result["question"]["text"],
                    "allowed_roles": result["question"].get("roles") or ["admin"],
                    "options": result["question"].get("options"),
                },
            )
            self.store.update("runs", run_id, {"state": "awaiting_input"})
            self.emit(run_id, "question.asked", {"question_id": qid, **result["question"]})
            return {"pause": True, "question_id": qid}
        self.emit(run_id, "step.finished", {"id": step["id"], "ok": result.get("ok"), "summary": result.get("summary")})
        if not result.get("ok"):
            return {"failed": True, "error": result.get("error") or result.get("reason")}
        return result

    def get_run(self, run_id: str) -> dict[str, Any]:
        run = self.store.get("runs", run_id)
        events = sorted(self.store.find("events", run_id=run_id), key=lambda e: e["seq"])
        approvals = self.store.find("approvals", run_id=run_id)
        questions = self.store.find("questions", run_id=run_id)
        return {"run": run, "events": events, "approvals": approvals, "questions": questions}

    def _resolve_service(self, prompt: str):
        """Whole-word service match shared with the decision service. Two services that tie resolve to none."""
        from app.decide.slots import match_services

        hits = match_services(prompt, self.registry)
        if len(hits) == 1:
            return hits[0][0]
        if not hits:
            # The image repository name is also accepted, as a whole word.
            import re

            low = prompt.lower()
            repos = [svc for svc in self.registry.services.values() if svc.acr_repo and re.search(rf"(?<![a-z0-9_-]){re.escape(svc.acr_repo.lower())}(?![a-z0-9_-])", low)]
            return repos[0] if len(repos) == 1 else None
        return None

    def _zone_for(self, workflow: str) -> str:
        return {
            "staging": "staging",
            "candidate_platform": "candidate-platform",
            "patch_release": "patch",
            "single_service_release": "production",
            "full_production_release": "production",
            "individual_prod_deploy": "production",
            "rollback": "production",
            "cherry_pick": "operations",
        }.get(workflow, "analysis")
