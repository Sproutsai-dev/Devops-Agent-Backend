"""Allow-list and never-touch jobs (section 3.2, D29). Names are never invented."""

from __future__ import annotations

# Jobs and views the agent must never touch. Cannot be enabled from the UI.
NEVER_TOUCH: frozenset[str] = frozenset(
    {
        "Patch Release Preprod",
        "nlp-preprod-pipelines",
        "software-preprod-pipelines",
        "Preprod-Deployments-Trigger",
        "demo-metantz",
        "metantz",
        "Metantz-GoldTag-UpdateReleaseNote",
        "GoldTag-UpdateReleaseNote",
        "Agentic Analytics",
        "DisasterRecovery",
        "MongoBackups",
        "NLP-DB-Migration",
        "Linkedin-Extraction",
        "gcp-secret-rotation",
        "automation-test",
        "CP-Deployments-Trigger",
        "Clean-Sprouts-Docker-Images",
        "VM-Docker-Prune-Daily",
        "Fetch-ProdJobs-Tags",
    }
)

ALLOWED_VIEWS: frozenset[str] = frozenset(
    {
        "software-stack-pipelines",
        "nlp-dev-pipelines",
        "candidate-platform",
        "Patch Release",
        "production",
        "NLP-prod",
        "Release",
    }
)

# Full production release may trigger only this job in the Release view (D10, D11).
FULL_RELEASE_TRIGGER = "Release/Prod-Deployments-Trigger"

# GTM jobs are excluded from full release and GOLD updates (D11).
GTM_JOBS: frozenset[str] = frozenset(
    {
        "production/Sprouts-GTM-Backend-Prod-Deploy",
        "production/Sprouts-GTM-Frontend-Prod-Deploy",
        "Sprouts-GTM-Backend-Prod-Deploy",
        "Sprouts-GTM-Frontend-Prod-Deploy",
    }
)

STAGING_VIEWS: frozenset[str] = frozenset(
    {"software-stack-pipelines", "nlp-dev-pipelines"}
)
MEMBER_DEPLOY_VIEWS: frozenset[str] = frozenset(
    {"software-stack-pipelines", "nlp-dev-pipelines", "candidate-platform"}
)

# Path patterns that are always T3 (D16): keys stay on the VM.
FORBIDDEN_PATH_MARKERS: tuple[str, ...] = (
    ".pem",
    ".keyfile",
    ".env",
    "id_rsa",
    "id_ed25519",
)
FORBIDDEN_PATH_GLOBS: tuple[str, ...] = (
    "~/.ssh",
    "/root/.ssh",
    "key.json",
    "keys.json",
)


def job_is_protected_release(job: str) -> bool:
    """Production, patch, and gold jobs stay behind admin approval."""
    low = (job or "").lower()
    return any(part in low for part in ("prod", "patch", "gold", "preprod"))


def job_is_forbidden(job: str) -> bool:
    """True if the job or its view is on the never-touch list."""
    name = job.split("/")[-1]
    view = job.split("/")[0] if "/" in job else ""
    return name in NEVER_TOUCH or view in NEVER_TOUCH or job in NEVER_TOUCH


def view_is_allowed(view: str) -> bool:
    return view in ALLOWED_VIEWS
