"""API gateway: auth, roles, rate limits, SSE (section 5, 16.2)."""

from __future__ import annotations

import hmac
import json
import logging
import os
import threading
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from app import engine_process
from app.api import gateway
from app.api.security import check_csrf, client_ip
from app.config import get_settings
from app.connectors.live import live_health, make_world, probe_connector
from app.llm.detect import detect_provider
from app.llm.gateway import LLMGateway
from app.mcp.server import handle as mcp_handle
from app.policy.engine import PolicyEngine, Principal
from app.registry.discover import discover_registry
from app.registry.schema import load_registry
from app.runtime.engine import Runtime
from app.notify.mail import log_ses_status, send_mail
from app.fleet.machines import tagged_inventory
from app.secrets.create import SecretRefused, create_secret, vault_name
from app.secrets.pems import list_pem_files, log_pem_inventory
from app.secrets.vault import log_keyvault_inventory, vault
from app.store import files
from app.store.links import link_existing_later, related
from app.store.mongo_client import (
    COLLECTIONS,
    CONSOLE_COLLECTIONS,
    clean_fields,
    clean_filter,
    connect_from_keyvault,
    count_docs,
    database,
    find_docs,
    get_doc,
    insert_doc,
    list_docs,
    patch_docs,
    remove_doc,
    remove_docs,
    status as mongo_status,
    upsert,
)
from app.store.masking import MASK_PLACEHOLDER, mask_text
from app.store.memory import MemoryStore

logger = logging.getLogger(__name__)

settings = get_settings()
store = MemoryStore()
# Tests set MOCK_CONNECTORS=true. Production compose and .env leave it false.
world = make_world(settings.mock_connectors)
registry = load_registry()
policy = PolicyEngine(kill_switch=settings.kill_switch)
runtime = Runtime(store=store, world=world, registry=registry, policy=policy, shadow=settings.shadow_mode)
llm = LLMGateway(vault)
llm.mode = settings.llm_mode
llm.settings["mode"] = settings.llm_mode

def log_database_connection() -> None:
    """Connect with the Key Vault MONGODB secret. The URI is never logged."""
    connect_from_keyvault()


def require_database() -> None:
    """Refuse to start without the database instead of keeping chats and approvals in memory. REQUIRE_MONGO=off allows it."""
    from app.store.mongo_client import status

    if os.environ.get("REQUIRE_MONGO", "on").strip().lower() != "off" and not status()["connected"]:
        raise RuntimeError(f"The database is required and did not connect: {status()['detail']}")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Log Key Vault names and the Mongo ping once, when the API process starts."""
    # Tests set MOCK_CONNECTORS so they never reach the vault or a real database.
    if not settings.mock_connectors and not os.environ.get("PYTEST_CURRENT_TEST"):
        # Show application logs in the uvicorn terminal even when the root logger is quiet.
        app_logger = logging.getLogger("app")
        if not app_logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
            app_logger.setLevel(logging.INFO)
            app_logger.addHandler(handler)
        log_keyvault_inventory()
        log_pem_inventory()
        log_database_connection()
        require_database()
        if database() is not None and os.environ.get("LINK_RECORDS", "on").lower() != "off":
            # Records saved by an older version get their links. It only adds them, and finds nothing to do the next time.
            link_existing_later(database())
        log_ses_status()
        # In the background: a slow iDrive must not delay the start.
        threading.Thread(target=files.log_status, name="idrive-status", daemon=True).start()
        from app.notify.outbox import get_outbox

        get_outbox().start()
        if os.environ.get("DECIDE_WARM", "on").lower() != "off":
            # Jenkins jobs, Grafana datasources, Azure groups and machines stay cached, so questions do not wait on them.
            from app.decide.providers import get_providers, start_warmer

            start_warmer(get_providers())
        if os.environ.get("KNOWLEDGE_REFRESH", "on").lower() != "off" and os.environ.get("MOCK_CONNECTORS", "").lower() not in {"1", "true", "yes"}:
            # Connected sources and the release/deploy code are saved to Mongo and kept fresh, so every question has them as context.
            from app.decide.knowledge import start_refresher

            start_refresher()
        # The agent loop tells the console when an investigation or a deploy watch ends. The poller, which opens
        # investigations on its own, starts only with AGENT_AUTO_INVESTIGATE=on.
        from app.agentic.triggers import start_poller
        from app.agentic.service import install_finish_hook

        install_finish_hook()
        from app.decide.remediation import close_interrupted_later

        close_interrupted_later()
        start_poller()
    engine_process.start()
    yield
    await engine_process.stop()
    await gateway.close()


app = FastAPI(title="SproutsAI DevOps and Operations Agent", version="0.1.0", lifespan=lifespan)
# The console at :3847 calls this API from the browser. List that origin, and PATCH, explicitly.
_console_origins = list(
    dict.fromkeys(
        [
            settings.console_url.rstrip("/"),
            "http://127.0.0.1:3847",
            "http://localhost:3847",
        ]
    )
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_console_origins,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


_LOCAL_CALLERS = {"127.0.0.1", "::1", "localhost", "testclient"}


def _caller_is_local(request: Request) -> bool:
    host = (request.client.host if request.client else "") or ""
    return host in _LOCAL_CALLERS


def current_principal(
    request: Request,
    x_ops_role: str = Header(default=""),
    x_ops_user: str = Header(default=""),
    x_ops_email: str = Header(default=""),
    x_ops_name: str = Header(default=""),
    x_ops_token: str = Header(default=""),
) -> Principal:
    # A caller may only claim a role after proving it is the console. With a token set, the token is
    # that proof. Without one, only a process on this machine is trusted; anything else is refused.
    expected = os.environ.get("OPS_INTERNAL_TOKEN") or ""
    if expected:
        if not hmac.compare_digest(x_ops_token, expected):
            raise HTTPException(status_code=401, detail="unauthorized")
    elif not _caller_is_local(request):
        raise HTTPException(status_code=401, detail="OPS_INTERNAL_TOKEN is not set; only local callers are accepted")
    role = x_ops_role if x_ops_role in {"admin", "member"} else "member"
    return Principal(
        user_id=x_ops_user or "anonymous",
        role=role,
        email=x_ops_email,
        name=x_ops_name or "Operator",
    )


from app.api.decide_routes import build_router as _decide_router  # noqa: E402

app.include_router(_decide_router(settings.api_prefix, current_principal))

from app.api.connect_routes import build_router as _connect_router  # noqa: E402

app.include_router(_connect_router(settings.api_prefix, current_principal))


_HITS: dict[str, list[float]] = {}
_PROBE = (
    "/wp-admin",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/.env",
)


@app.middleware("http")
async def csrf_and_mask(request: Request, call_next):
    path = request.url.path
    # Scanner paths never reach the app.
    if any(path == item or path.startswith(item + "/") for item in _PROBE):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if engine_process.wanted() and gateway.for_engine(request, settings.api_prefix):
        # The engine checks the sign-in, cross-site writes and the number of sign-in attempts itself.
        return _hardened(await gateway.forward(request))
    if not path.startswith("/webhooks/"):
        # One IP gets 120 API calls a minute. The health check is not counted.
        # The console server calls /internal many times for one page. Those are not browser traffic.
        if path not in {"/health", "/ready"} and not path.startswith(f"{settings.api_prefix}/internal/"):
            now = time.time()
            ip = client_ip(request) or "unknown"
            recent = [stamp for stamp in _HITS.get(ip, []) if now - stamp < 60]
            if len(recent) >= 120:
                return JSONResponse({"detail": "too many requests"}, status_code=429)
            recent.append(now)
            _HITS[ip] = recent
        try:
            check_csrf(request)
        except HTTPException as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    return _hardened(await call_next(request))


def _hardened(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/ready")
async def ready():
    """200 once the engine answers too. Deployments wait for this."""
    up = await gateway.ready()
    return JSONResponse({"ok": up, "engine": up}, status_code=200 if up else 503)


class MessageIn(BaseModel):
    content: str = Field(min_length=1, max_length=8000)


class ApproveIn(BaseModel):
    plan_hash: str
    typed_name: str | None = None


class AnswerIn(BaseModel):
    answer: str


class ConnectorIn(BaseModel):
    type: str
    name: str
    settings: dict[str, Any] = Field(default_factory=dict)
    secret_ref: str | None = None


class LlmDetectIn(BaseModel):
    key: str
    base_url: str = ""


class LlmUpdateIn(BaseModel):
    mode: str | None = None
    hostedBaseUrlSecret: str | None = None
    hostedModelSecret: str | None = None
    apiBaseUrl: str | None = None


class LiveWritesIn(BaseModel):
    enabled: bool | None = None


class McpIn(BaseModel):
    jsonrpc: str = "2.0"
    id: int | str | None = None
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


@app.get("/healthz")
def healthz():
    return {"ok": True, "shadow": runtime.shadow, "kill_switch": policy.kill_switch}


class StoreIn(BaseModel):
    doc: dict[str, Any] = Field(default_factory=dict)


class DataIn(BaseModel):
    op: str
    collection: str
    filter: dict[str, Any] = Field(default_factory=dict)
    doc: dict[str, Any] = Field(default_factory=dict)
    fields: dict[str, Any] = Field(default_factory=dict)
    sort: dict[str, int] = Field(default_factory=dict)
    limit: int = 0


class SecretIn(BaseModel):
    name: str
    value: str


class NewSecretIn(BaseModel):
    name: str
    value: str
    replace: bool = False


class MailIn(BaseModel):
    to: str
    subject: str
    text: str
    html: str | None = None


def _known_collection(name: str) -> None:
    if name not in COLLECTIONS:
        raise HTTPException(404, "unknown collection")


@app.get(f"{settings.api_prefix}/data/mongo")
def data_mongo(principal: Principal = Depends(current_principal)):
    """Connection status only. The URI is never returned."""
    return mongo_status()


@app.get(f"{settings.api_prefix}/internal/secrets/present")
def secret_present(name: str, principal: Principal = Depends(current_principal)):
    """Whether a logical key resolves. The value is not returned."""
    if principal.role != "admin":
        raise HTTPException(403)
    return {"name": name, "present": bool(vault.has(name))}


@app.post(f"{settings.api_prefix}/internal/secrets")
def save_secret(body: SecretIn, principal: Principal = Depends(current_principal)):
    """Store a secret in Key Vault. The value is never logged."""
    if principal.role != "admin":
        raise HTTPException(403)
    if not body.name.strip() or not body.value:
        raise HTTPException(400, "name and value required")
    vault.put(body.name.strip(), body.value)
    return {"ok": True}


@app.get(f"{settings.api_prefix}/internal/keyvault")
def keyvault_target(principal: Principal = Depends(current_principal)):
    """The vault that new secrets go to."""
    if principal.role != "admin":
        raise HTTPException(403)
    return {"vault": vault_name()}


@app.post(f"{settings.api_prefix}/internal/keyvault")
def keyvault_create(body: NewSecretIn, principal: Principal = Depends(current_principal)):
    """Create a secret under a name the admin chose. Success means that Azure stored it."""
    if principal.role != "admin":
        raise HTTPException(403)
    try:
        saved = create_secret(body.name, body.value, body.replace)
    except SecretRefused as exc:
        return JSONResponse({"detail": exc.detail, "exists": exc.exists}, status_code=exc.status)
    logger.info("keyvault secret name=%s saved by user=%s", saved["name"], principal.user_id)
    return saved


@app.post(f"{settings.api_prefix}/internal/mail")
def internal_mail(body: MailIn, principal: Principal = Depends(current_principal)):
    """Send one SES message. SMTP credentials stay inside this process."""
    if principal.role != "admin":
        raise HTTPException(403)
    try:
        send_mail(body.to, body.subject, body.text, body.html)
    except RuntimeError as exc:
        raise HTTPException(502, str(exc))
    except Exception as exc:
        logger.info("mail send failed error=%s", type(exc).__name__)
        raise HTTPException(502, "Amazon SES is not configured")
    return {"ok": True}


@app.post(f"{settings.api_prefix}/internal/data")
def console_data(body: DataIn, principal: Principal = Depends(current_principal)):
    """Mongo reads and writes for the console server. The browser is not given this route."""
    if principal.role != "admin":
        raise HTTPException(403)
    if body.collection not in CONSOLE_COLLECTIONS:
        raise HTTPException(404, "unknown collection")
    if body.op not in {"find", "insert", "patch", "remove", "count"}:
        raise HTTPException(400, "unknown operation")
    try:
        filt = clean_filter(body.filter)
        fields = clean_fields(body.fields) if body.op == "patch" else {}
        doc = clean_fields(body.doc) if body.op == "insert" else {}
    except ValueError:
        raise HTTPException(400, "query is not allowed")
    sort = {}
    for key, direction in (body.sort or {}).items():
        if not isinstance(key, str) or key.startswith("$") or direction not in (1, -1):
            raise HTTPException(400, "sort is not allowed")
        sort[key] = direction
    if body.op in {"remove", "patch"} and not filt:
        raise HTTPException(400, "filter is required")
    limit = min(max(int(body.limit or 0), 0), 2000)
    if body.op == "find" and limit == 0:
        limit = 2000
    try:
        if body.op == "find":
            return {"docs": find_docs(body.collection, filt, sort or None, limit)}
        if body.op == "insert":
            insert_doc(body.collection, files.move_out(doc) if body.collection == files.COLLECTION else doc)
            return {"ok": True}
        if body.op == "patch":
            if body.collection == files.COLLECTION and "content_b64" in fields:
                # A new version of a file. Nothing is uploaded when the row is not there: the caller then inserts it.
                rows = find_docs(body.collection, filt, None, 2)
                if not rows:
                    return {"matched": 0}
                if len(rows) > 1:
                    raise HTTPException(400, "one file at a time")
                fields = files.move_out({**fields, "id": rows[0]["id"]}, str(rows[0].get("storage_key") or ""))
                if rows[0].get("content_b64"):
                    fields["content_b64"] = None
            return {"matched": patch_docs(body.collection, filt, fields)}
        if body.op == "remove":
            if body.collection == files.COLLECTION:
                files.delete(find_docs(body.collection, filt, None, 0))
            return {"deleted": remove_docs(body.collection, filt)}
        return {"n": count_docs(body.collection, filt)}
    except files.BadFile as exc:
        raise HTTPException(400, str(exc))
    except files.FilesNotSetUp as exc:
        # 422 tells the engine not to repeat the save.
        raise HTTPException(422, str(exc))
    except files.FileStoreDown as exc:
        raise HTTPException(503, str(exc))
    except RuntimeError:
        raise HTTPException(503, "database unavailable")


@app.get(f"{settings.api_prefix}/internal/files/{{name}}")
def stored_file(name: str, principal: Principal = Depends(current_principal)):
    """The bytes of one report file, for the console server. It decides who may have the file."""
    if principal.role != "admin":
        raise HTTPException(403)
    try:
        rows = find_docs(files.COLLECTION, {"id": name}, None, 1)
        content = files.read(rows[0]) if rows else None
    except (files.FilesNotSetUp, files.FileStoreDown) as exc:
        raise HTTPException(503, str(exc))
    except RuntimeError:
        raise HTTPException(503, "database unavailable")
    if content is None:
        raise HTTPException(404, "no such file")
    return Response(content, media_type=str(rows[0].get("content_type") or "application/octet-stream"), headers={"cache-control": "private, no-store"})


@app.get(f"{settings.api_prefix}/store/{{collection}}")
def store_list(collection: str, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    _known_collection(collection)
    if database() is None:
        # An empty list would read as "nothing is stored".
        raise HTTPException(503, "database unavailable")
    return {"docs": list_docs(collection)}


@app.get(f"{settings.api_prefix}/store/{{collection}}/{{doc_id}}")
def store_get(collection: str, doc_id: str, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    _known_collection(collection)
    if database() is None:
        raise HTTPException(503, "database unavailable")
    return {"doc": get_doc(collection, doc_id)}


@app.put(f"{settings.api_prefix}/store/{{collection}}/{{doc_id}}")
def store_put(collection: str, doc_id: str, body: StoreIn, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    _known_collection(collection)
    if not upsert(collection, doc_id, body.doc):
        # The caller tries again until the document is stored. "ok" here would lose it.
        raise HTTPException(503, "database unavailable")
    return {"ok": True}


@app.delete(f"{settings.api_prefix}/store/{{collection}}/{{doc_id}}")
def store_delete(collection: str, doc_id: str, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    _known_collection(collection)
    if not remove_doc(collection, doc_id):
        raise HTTPException(503, "database unavailable")
    return {"ok": True}


@app.get(f"{settings.api_prefix}/records/{{record_id}}")
def related_records(record_id: str, collection: str = "", brief: bool = False, principal: Principal = Depends(current_principal)):
    """One record by its id, and every record connected to it. ``brief`` gives only the ids, links and dates."""
    if principal.role != "admin":
        raise HTTPException(403)
    db = database()
    if db is None:
        raise HTTPException(503, "database unavailable")
    found = related(db, record_id, collection, brief)
    if found is None:
        raise HTTPException(404, "No record has this id.")
    return found


@app.get(f"{settings.api_prefix}/pems")
def pem_names(principal: Principal = Depends(current_principal)):
    """PEM file names from the creds folder. File contents are not returned."""
    if principal.role != "admin":
        raise HTTPException(403)
    names = list_pem_files()
    machines = tagged_inventory(names)
    return {"files": names, "count": len(names), "machines": machines}


@app.post(f"{settings.api_prefix}/mcp")
def mcp_endpoint(body: McpIn, principal: Principal = Depends(current_principal)):
    """MCP JSON-RPC: initialize, tools/list, and tools/call. Writes are not tools."""
    try:
        result = mcp_handle(body.method, body.params, world, role=principal.role)
    except KeyError:
        return {"jsonrpc": "2.0", "id": body.id, "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": body.id, "result": result}


@app.get(f"{settings.api_prefix}/me")
def me(principal: Principal = Depends(current_principal)):
    return {
        "user": {"id": principal.user_id, "role": principal.role, "name": principal.name, "email": principal.email},
        "capabilities": runtime.capabilities(principal),
        "kill_switch": policy.kill_switch,
        "shadow": runtime.shadow,
        "live_writes": not runtime.shadow,
        "llm_mode": llm.mode,
        "vault": bool(os.environ.get("AZURE_CLIENT_ID") and os.environ.get("AZURE_TENANT_ID")),
        "mongo": bool(mongo_status().get("connected")),
        "sample_data": False,
    }


_LEGACY_RETIRED = "This endpoint is retired. Ask through the console chat (/api/v1/decide/...)."


def _legacy_engine_on() -> bool:
    """The old release engine (app/runtime/engine.py) answers only when LEGACY_ENGINE is on. Default off."""
    return os.environ.get("LEGACY_ENGINE", "off").strip().lower() in {"1", "on", "true", "yes"}


@app.post(f"{settings.api_prefix}/conversations")
def create_conversation(body: MessageIn, request: Request, principal: Principal = Depends(current_principal)):
    # CSRF runs in middleware and auth in the dependency, both before this gate.
    if not _legacy_engine_on():
        raise HTTPException(status_code=410, detail=_LEGACY_RETIRED)
    result = runtime.start_prompt(body.content, principal)
    return result


@app.post(f"{settings.api_prefix}/conversations/{{cid}}/messages")
def post_message(cid: str, body: MessageIn, principal: Principal = Depends(current_principal)):
    if not _legacy_engine_on():
        raise HTTPException(status_code=410, detail=_LEGACY_RETIRED)
    return runtime.start_prompt(body.content, principal)


@app.get(f"{settings.api_prefix}/runs")
def list_runs(principal: Principal = Depends(current_principal)):
    runs = list(store.collections["runs"].values())
    if principal.role != "admin":
        runs = [r for r in runs if r.get("requested_by") == principal.user_id]
    return {"runs": runs, "capabilities": runtime.capabilities(principal)}


def _can_see_run(run: dict[str, Any] | None, principal: Principal) -> bool:
    if not run:
        return False
    return principal.role == "admin" or run.get("requested_by") == principal.user_id


@app.get(f"{settings.api_prefix}/runs/{{run_id}}")
def get_run(run_id: str, principal: Principal = Depends(current_principal)):
    data = runtime.get_run(run_id)
    if not _can_see_run(data.get("run"), principal):
        raise HTTPException(404)
    return {**data, "capabilities": runtime.capabilities(principal)}


@app.get(f"{settings.api_prefix}/runs/{{run_id}}/events")
def run_events(run_id: str, after: int = 0, principal: Principal = Depends(current_principal)):
    run = store.get("runs", run_id)
    if not _can_see_run(run, principal):
        raise HTTPException(404)
    events = [e for e in store.find("events", run_id=run_id) if e["seq"] > after]
    return {"events": sorted(events, key=lambda e: e["seq"])}


@app.post(f"{settings.api_prefix}/runs/{{run_id}}/approve")
def approve(run_id: str, body: ApproveIn, request: Request, principal: Principal = Depends(current_principal)):
    try:
        return runtime.approve(run_id, principal, plan_hash_value=body.plan_hash, typed_name=body.typed_name, ip=client_ip(request))
    except PermissionError as exc:
        store.insert("audit_events", {"actor": principal.user_id, "action": "refused", "reason": str(exc)})
        raise HTTPException(403, str(exc))


@app.post(f"{settings.api_prefix}/runs/{{run_id}}/cancel")
def cancel(run_id: str, principal: Principal = Depends(current_principal)):
    run = store.get("runs", run_id)
    if not _can_see_run(run, principal):
        raise HTTPException(404)
    return runtime.reject(run_id, principal)


@app.post(f"{settings.api_prefix}/questions/{{qid}}/answer")
def answer(qid: str, body: AnswerIn, principal: Principal = Depends(current_principal)):
    try:
        return runtime.answer_question(qid, principal, body.answer)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))


@app.get(f"{settings.api_prefix}/health/services")
def health_services(principal: Principal = Depends(current_principal)):
    """Live board. Prometheus `up` when it answers; otherwise each service stays unmonitored. Never a stored snapshot."""
    tiles: dict[str, dict[str, Any]] = {}
    for svc in registry.services.values():
        tiles[svc.name] = {
            "name": svc.name,
            "status": "unmonitored",
            "error_rate": -1,
            "tag": "unmonitored",
            "full_release": svc.full_release,
        }
    source = "registry"
    if not settings.mock_connectors:
        for row in live_health():
            source = "prometheus"
            current = tiles.get(row["name"], {})
            tiles[row["name"]] = {
                "name": row["name"],
                "status": row["status"],
                "error_rate": row.get("error_rate", -1),
                "tag": row.get("tag") or "live",
                "full_release": current.get("full_release", True),
            }
    return {"services": list(tiles.values()), "source": source}


@app.get(f"{settings.api_prefix}/reports/{{run_id}}")
def get_report(run_id: str, principal: Principal = Depends(current_principal)):
    reports = store.find("reports", run_id=run_id)
    if not reports:
        raise HTTPException(404)
    return reports[-1]


@app.get(f"{settings.api_prefix}/files/{{file_id}}")
def get_file(file_id: str, principal: Principal = Depends(current_principal)):
    doc = store.get("generated_files", file_id)
    if not doc:
        raise HTTPException(404)
    return doc


DEFAULT_CONNECTORS = [
    {"id": "jenkins", "name": "Jenkins", "type": "jenkins", "status": "disconnected", "note": "JENKINS_URL, JENKINS_USER and JENKINS_ADMIN_TOKEN from the backend settings."},
    {"id": "prometheus", "name": "Prometheus", "type": "prometheus", "status": "disconnected", "note": "Live /api/v1/query against PROMETHEUS_URL."},
    {"id": "grafana", "name": "Grafana metrics", "type": "grafana", "status": "disconnected", "note": "GRAFANA_METRICS_URL."},
    {"id": "grafana_logs", "name": "Grafana logs", "type": "grafana_logs", "status": "disconnected", "unencrypted": True, "note": "Log lines from the Grafana logs datasource."},
    {"id": "vm", "name": "sprouts-test-db", "type": "vm", "status": "disconnected", "note": "PEM is a file in the creds folder."},
    {"id": "edge", "name": "Amaara (edge)", "type": "edge", "status": "offline", "note": "Outbound-only collector."},
    {"id": "azure", "name": "Azure", "type": "azure", "status": "disconnected", "note": "ARM + Cost Management via the Key Vault service principal."},
    {"id": "github", "name": "GitHub", "type": "github", "status": "disconnected", "note": "GITHUB_TOKEN from Key Vault."},
]

DEFAULT_PROMPTS = [
    {"id": "p-staging", "title": "Deploy a service", "prompt": "Deploy sptsbackend to staging", "agent": "release", "enabled": True, "adminOnly": False},
    {"id": "p-patch", "title": "Patch release", "prompt": "Patch release resume match", "agent": "release", "enabled": True, "adminOnly": True},
    {"id": "p-slow", "title": "Why is X slow?", "prompt": "Why is sptsbackend slow since 3 pm?", "agent": "operations", "enabled": True, "adminOnly": False},
    {"id": "p-cost", "title": "Cost PDF", "prompt": "Give me a detailed cost analysis for November as a PDF", "agent": "operations", "enabled": True, "adminOnly": True},
    {"id": "p-cp", "title": "Candidate platform", "prompt": "Deploy frauddetection-cv to candidate platform", "agent": "release", "enabled": True, "adminOnly": False},
    {"id": "p-errors", "title": "Recent errors", "prompt": "Show errors for sproutsbackend in the last 30 minutes", "agent": "operations", "enabled": True, "adminOnly": False},
    {"id": "p-gold", "title": "Full GOLD release", "prompt": "Do a full release for assessment service", "agent": "release", "enabled": True, "adminOnly": True},
    {"id": "p-rollback", "title": "Rollback", "prompt": "Rollback assessment-service to the previous GOLD tag", "agent": "release", "enabled": True, "adminOnly": True},
]


def _ensure_catalog() -> None:
    if not store.find("connectors"):
        for item in DEFAULT_CONNECTORS:
            store.insert("connectors", dict(item), id_field="id")
    if not store.find("prompts"):
        for item in DEFAULT_PROMPTS:
            store.insert("prompts", dict(item), id_field="id")


_ensure_catalog()


@app.get(f"{settings.api_prefix}/connectors")
def list_connectors(principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    _ensure_catalog()
    return {"connectors": store.find("connectors")}


@app.post(f"{settings.api_prefix}/connectors")
def add_connector(body: ConnectorIn, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    secret_ref = None
    if body.secret_ref:
        # Store a reference only. The value lives in Key Vault (gpt-gateway pattern).
        secret_ref = vault.put(f"connector-{body.name}", body.secret_ref)
        body.secret_ref = None
    doc_id = store.insert(
        "connectors",
        {"type": body.type, "name": body.name, "settings": body.settings, "secret_ref": secret_ref, "status": "unknown"},
    )
    return {"id": doc_id, "secret": MASK_PLACEHOLDER}


@app.post(f"{settings.api_prefix}/connectors/{{cid}}/test")
def test_connector(cid: str, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    doc = store.get("connectors", cid)
    if not doc:
        raise HTTPException(404)
    result = probe_connector(doc.get("type") or cid)
    store.update(
        "connectors",
        cid,
        {"lastTest": "now", "status": result["status"], "note": result.get("detail")},
    )
    return {
        "ok": result["ok"],
        "hostname": doc.get("name"),
        "fingerprint": result.get("fingerprint"),
        "status": result["status"],
        "detail": result.get("detail"),
    }


@app.post(f"{settings.api_prefix}/connectors/{{cid}}/connect")
def connect_connector(cid: str, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    if not store.get("connectors", cid):
        raise HTTPException(404)
    probed = test_connector(cid, principal)
    return {"connector": store.get("connectors", cid), "secret": MASK_PLACEHOLDER, **probed}


@app.post(f"{settings.api_prefix}/connectors/{{cid}}/disconnect")
def disconnect_connector(cid: str, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    if not store.get("connectors", cid):
        raise HTTPException(404)
    return {"connector": store.update("connectors", cid, {"status": "disconnected"})}


@app.get(f"{settings.api_prefix}/prompts")
def list_prompts(principal: Principal = Depends(current_principal)):
    _ensure_catalog()
    prompts = store.find("prompts")
    if principal.role != "admin":
        prompts = [p for p in prompts if p.get("enabled") and not p.get("adminOnly")]
    return {"prompts": prompts}


class PromptIn(BaseModel):
    title: str
    prompt: str
    agent: str = "operations"
    enabled: bool = True
    adminOnly: bool = False
    id: str | None = None


@app.post(f"{settings.api_prefix}/prompts")
def create_prompt(body: PromptIn, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    if body.id and store.get("prompts", body.id):
        return {"prompt": store.update("prompts", body.id, body.model_dump(exclude={"id"}))}
    key = store.insert("prompts", body.model_dump(exclude={"id"}), id_field="id")
    return {"prompt": store.get("prompts", key)}


class PromptEnabledIn(BaseModel):
    enabled: bool


@app.post(f"{settings.api_prefix}/prompts/{{pid}}/enabled")
def enable_prompt(pid: str, body: PromptEnabledIn, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    if not store.get("prompts", pid):
        raise HTTPException(404)
    return {"prompt": store.update("prompts", pid, {"enabled": body.enabled})}


@app.get(f"{settings.api_prefix}/notifications")
def list_notifications(principal: Principal = Depends(current_principal)):
    notes = store.find("notifications")
    return {"notifications": notes}


@app.post(f"{settings.api_prefix}/notifications/{{nid}}/read")
def read_notification(nid: str, principal: Principal = Depends(current_principal)):
    doc = store.get("notifications", nid)
    if not doc:
        raise HTTPException(404)
    # Read markers are per operator so one teammate cannot clear another's unread state.
    read_by = list(doc.get("read_by") or [])
    if principal.user_id not in read_by:
        read_by.append(principal.user_id)
    return {"notification": store.update("notifications", nid, {"acknowledged": True, "read_by": read_by})}


@app.get(f"{settings.api_prefix}/reports/{{run_id}}/download")
def download_report(run_id: str, principal: Principal = Depends(current_principal)):
    data = runtime.get_run(run_id)
    if not _can_see_run(data.get("run"), principal):
        raise HTTPException(404)
    run = data["run"]
    body = run.get("report") or f"Run {run_id} has no report yet."
    return {"filename": f"{run_id}-{run.get('workflow', 'run')}.md", "content": f"# {run.get('prompt')}\n\n{body}\n"}


@app.get(f"{settings.api_prefix}/settings/llm")
def get_llm(principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    return {
        "llm": {
            "mode": llm.mode,
            "hostedBaseUrlSecret": llm.hosted_base_secret,
            "hostedModelSecret": llm.hosted_model_secret,
            "apiBaseUrl": llm.settings.get("base_url") or "",
            "apiKeySet": bool(vault.has("llm-primary")),
        },
        "vault": bool(os.environ.get("AZURE_CLIENT_ID") and os.environ.get("AZURE_TENANT_ID")),
        "settings": llm.settings,
    }


@app.post(f"{settings.api_prefix}/settings/llm")
def update_llm(body: LlmUpdateIn, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    if body.mode in {"hosted", "api_key"}:
        llm.mode = body.mode
        llm.settings["mode"] = body.mode
    if body.hostedBaseUrlSecret:
        llm.hosted_base_secret = body.hostedBaseUrlSecret.strip()
    if body.hostedModelSecret:
        llm.hosted_model_secret = body.hostedModelSecret.strip()
    if body.apiBaseUrl is not None:
        llm.settings["base_url"] = body.apiBaseUrl
    return get_llm(principal)


@app.post(f"{settings.api_prefix}/settings/llm/test")
async def test_llm(principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    try:
        result = await llm.generate([{"role": "user", "content": "Reply with the single word pong."}])
    except RuntimeError as exc:
        raise HTTPException(502, str(exc))
    if result.get("mocked"):
        raise HTTPException(502, "Hosted LLM endpoint is not configured. Set LLM_HOSTED_BASE_URL.")
    content = result.get("content")
    preview = content if isinstance(content, str) else str(content)
    return {"ok": True, "preview": preview[:200]}


@app.post(f"{settings.api_prefix}/settings/llm/detect")
def detect_llm(body: LlmDetectIn, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    # Hosted mode never accepts a pasted vendor key.
    if llm.mode == "hosted":
        raise HTTPException(
            409,
            "Hosted LLM is on. Direct API keys are disabled. Switch to Direct API key to store a vendor key.",
        )
    detection = detect_provider(body.key, body.base_url)
    vault.put("llm-primary", body.key)
    configured = llm.configure(body.key, body.base_url)
    return {"detection": detection.__dict__, "settings": configured, "key": MASK_PLACEHOLDER}


@app.get(f"{settings.api_prefix}/services")
def get_services(principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    return {
        "services": [
            {"name": s.name, "acr_repo": s.acr_repo, "prod_deploy_jobs": s.prod_deploy_jobs, "full_release": s.full_release, "confirm": s.confirm}
            for s in registry.services.values()
        ]
    }


@app.post(f"{settings.api_prefix}/services/discover")
def discover(principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    jobs = []
    for full, meta in world.jenkins.jobs.items():
        jobs.append({"name": meta["name"], "view": meta["view"], "script": meta["config"]})
    draft = discover_registry(jobs)
    return draft


@app.post(f"{settings.api_prefix}/system/pause-writes")
def kill_switch(principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    policy.kill_switch = not policy.kill_switch
    runtime.emit("system", "killswitch.changed", {"enabled": policy.kill_switch})
    return {"kill_switch": policy.kill_switch}


@app.post(f"{settings.api_prefix}/system/live-writes")
def live_writes(body: LiveWritesIn, principal: Principal = Depends(current_principal)):
    if principal.role != "admin":
        raise HTTPException(403)
    enabled = (not runtime.shadow) if body.enabled is None else bool(body.enabled)
    runtime.shadow = not enabled
    runtime.emit("system", "live_writes.changed", {"enabled": enabled})
    return {"live_writes": enabled}


def _require_webhook_token(request: Request) -> None:
    """Webhooks carry a shared secret. With none configured they are refused."""
    expected = os.environ.get("OPS_WEBHOOK_TOKEN") or ""
    supplied = request.headers.get("x-webhook-token") or ""
    if not expected:
        raise HTTPException(503, "OPS_WEBHOOK_TOKEN is not set")
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(401, "unauthorized")


@app.post("/webhooks/alertmanager")
async def alertmanager_webhook(request: Request):
    """Every alert becomes one notice and one mail. It opens an investigation only with AGENT_AUTO_INVESTIGATE=on."""
    _require_webhook_token(request)
    payload = await request.json()
    from starlette.concurrency import run_in_threadpool

    from app.agentic.triggers import from_alertmanager, handle, link_alert, record_alert, tell_alerts

    alert_id = await run_in_threadpool(record_alert, mask_text(json.dumps(payload))[:2000])

    payload = payload if isinstance(payload, dict) else {}
    await run_in_threadpool(tell_alerts, payload)
    outcomes = await run_in_threadpool(handle, from_alertmanager(payload))
    await run_in_threadpool(link_alert, alert_id, outcomes)
    return {"ok": True, "investigations": outcomes}


@app.post("/webhooks/jenkins")
async def jenkins_webhook(request: Request):
    """A failed build. It opens an investigation only with AGENT_AUTO_INVESTIGATE=on."""
    _require_webhook_token(request)
    payload = await request.json()
    from starlette.concurrency import run_in_threadpool

    from app.agentic.triggers import from_jenkins, handle

    outcomes = await run_in_threadpool(handle, from_jenkins(payload if isinstance(payload, dict) else {}))
    return {"ok": True, "received": True, "investigations": outcomes}


@app.get("/metrics")
def metrics():
    return {"runs": len(store.collections["runs"]), "kill_switch": int(policy.kill_switch)}
