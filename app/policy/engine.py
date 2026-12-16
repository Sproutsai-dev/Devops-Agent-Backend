"""Policy engine: deny by default. Role, zone, connector scope, risk tier (section 4, 7)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from app.policy.allowlist import (
    GTM_JOBS,
    MEMBER_DEPLOY_VIEWS,
    NEVER_TOUCH,
    job_is_forbidden,
    job_is_protected_release,
    view_is_allowed,
)
from app.policy.classifier import Classification, RiskTier


MEMBER_MODES = {"staging", "candidate_platform", "investigation", "logs", "metrics", "health"}
ADMIN_ONLY_MODES = {
    "patch_release",
    "cherry_pick",
    "single_service_release",
    "full_production_release",
    "individual_prod_deploy",
    "rollback",
    "pipeline_create",
    "azure",
    "vm",
    "cost",
    "edge_exec",
    "acr_cleanup",
    "consumer_create",
}


@dataclass
class Principal:
    user_id: str
    role: str  # member | admin
    email: str = ""
    name: str = ""


@dataclass
class PolicyDecision:
    allowed: bool
    reason: str
    needs_admin_approval: bool
    needs_requester_confirm: bool
    needs_typed_name: bool


class PolicyEngine:
    def __init__(self, kill_switch: bool = False) -> None:
        self.kill_switch = kill_switch

    def check(
        self,
        principal: Principal,
        *,
        mode: str,
        classification: Classification | None = None,
        job: str | None = None,
        view: str | None = None,
        zone: str | None = None,
        connector_allowed: bool = True,
    ) -> PolicyDecision:
        # Kill switch pauses all writes; reads continue (section 15).
        tier = classification.tier if classification else RiskTier.T0
        if self.kill_switch and tier != RiskTier.T0:
            return PolicyDecision(False, "kill switch: writes paused", False, False, False)

        if classification and classification.tier == RiskTier.T3:
            return PolicyDecision(False, classification.reason, False, False, False)

        if job and job_is_forbidden(job):
            return PolicyDecision(False, "never-touch job (section 3.2)", False, False, False)

        if view and not view_is_allowed(view):
            return PolicyDecision(False, f"view {view} is outside the allow-list", False, False, False)

        if not connector_allowed:
            return PolicyDecision(False, "connector out of scope", False, False, False)

        role = principal.role
        if role not in {"member", "admin"}:
            return PolicyDecision(False, "unmapped role cannot sign in", False, False, False)

        # Members: staging, candidate platform, read-only analysis (D2, D31).
        if role == "member":
            if mode in ADMIN_ONLY_MODES:
                return PolicyDecision(False, "member cannot run admin workflows", False, False, False)
            if view and view not in MEMBER_DEPLOY_VIEWS and tier != RiskTier.T0:
                return PolicyDecision(False, "member cannot write outside staging/CP", False, False, False)
            if zone in {"azure", "vm", "cost", "github_write"}:
                return PolicyDecision(False, "Azure, VM and cost data are admin-only", False, False, False)

        # Staging deploys run now. Patch, production, VM, and Azure writes still wait.
        if mode in {"staging", "candidate_platform"} and tier in {RiskTier.T0, RiskTier.T1}:
            if job and job_is_protected_release(job):
                return PolicyDecision(False, "staging cannot run a production, patch, or gold job", False, False, False)
            return PolicyDecision(True, "staging deploy runs without admin approval", False, False, False)

        # A read on any source runs now. A create, update, or insert waits for an admin.
        if tier == RiskTier.T0:
            return PolicyDecision(True, "read runs immediately", False, False, False)

        typed = tier == RiskTier.T2
        return PolicyDecision(
            True,
            "admin approval required before a write on any source",
            True,
            False,
            typed,
        )

    def assert_gtm_not_in_full_release(self, jobs: Iterable[str]) -> None:
        for job in jobs:
            if job in GTM_JOBS or job.split("/")[-1] in {j.split("/")[-1] for j in GTM_JOBS}:
                raise PermissionError("GTM jobs are excluded from full release (D11)")
