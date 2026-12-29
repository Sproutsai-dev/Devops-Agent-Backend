"""Platform settings. Secret values are never logged (D15, D32, section 6.8)."""

import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT = Path(__file__).resolve().parents[1]


def config_file(name: str) -> Path:
    """A file of the config folder, or the copy in the image when a folder mounted over config lacks it."""
    own, shipped = ROOT / "config" / name, ROOT / "config-default" / name
    return shipped if not own.is_file() and shipped.is_file() else own


class Settings(BaseSettings):
    """Runtime configuration. Names match section 6.8 and table 15."""

    # OPS_ENV_FILE picks another env file; set it to "" (tests do) to read no file at all.
    model_config = SettingsConfigDict(env_file=os.environ.get("OPS_ENV_FILE", ".env") or None, extra="ignore")

    app_name: str = "SproutsAI Operations Console"
    api_prefix: str = "/api/v1"
    mongo_uri: str = "mongodb://127.0.0.1:27017/?replicaSet=rs0"
    mongo_db: str = "ops_agent"
    redis_url: str = "redis://127.0.0.1:6379/0"
    auth_mode: str = Field(
        default="dev",
        description="dev | entra | breakglass. Published UI uses Cursor identity.",
    )
    entra_tenant_id: str = ""
    entra_client_id: str = ""
    entra_client_secret: str = ""
    entra_redirect_uri: str = ""
    # Vault URL matches gpt-gateway/azure_voult.py; override with AZURE_KEY_VAULT_URL.
    azure_key_vault_url: str = "https://nlp-cred.vault.azure.net/"
    blob_container: str = "ops-agent-evidence"
    shadow_mode: bool = False
    kill_switch: bool = False
    approval_ttl_hours: int = 24
    grafana_logs_url: str = "http://98.70.43.175:3200"
    grafana_logs_user: str = ""
    grafana_logs_password: str = ""
    grafana_metrics_url: str = "https://grafana-metrics.aiflow.net.in"
    grafana_metrics_user: str = ""
    grafana_metrics_password: str = ""
    prometheus_url: str = "https://prometheus.aiflow.net.in"
    prometheus_user: str = ""
    prometheus_password: str = ""
    cf_access_client_id: str = ""
    cf_access_client_secret: str = ""
    jenkins_url: str = "https://jenkins.aiflow.net.in"
    openai_compatible_base_url: str = ""
    openai_compatible_api_key: str = ""
    llm_model_router: str = "hosted-small"
    llm_model_planner: str = "hosted"
    registry_path: str = str(config_file("services.yaml"))
    # Standalone repo: scripts live next to the FastAPI package, not in a parent monorepo.
    scripts_dir: str = str(ROOT / "scripts")
    # Console that this API serves. UI clones set OPS_AGENT_API_URL to this process.
    console_url: str = "http://127.0.0.1:3847"
    mock_connectors: bool = False
    llm_mode: str = "hosted"


@lru_cache
def get_settings() -> Settings:
    return Settings()
