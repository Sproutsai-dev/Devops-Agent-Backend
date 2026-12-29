"""Who answers a call to /api/v1.

The engine calls this API with the internal token (x-ops-* headers) and gets the routes of this process: data, mail,
secrets, decisions. Everybody else gets the engine, which checks who they are: a person by the JWT the frontend sends,
the SDLC agent and the sub-agents by their own tokens.
"""

from __future__ import annotations

import logging
from typing import Optional

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

from app.engine_process import engine_url

logger = logging.getLogger(__name__)

_INTERNAL = ("x-ops-token", "x-ops-role", "x-ops-user")
_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length"}
_client: Optional[httpx.AsyncClient] = None


def for_engine(request: Request, prefix: str) -> bool:
    return request.url.path.startswith(f"{prefix}/") and not any(name in request.headers for name in _INTERNAL)


def _http() -> httpx.AsyncClient:
    global _client
    if _client is None:
        # No read limit: a chat answer or a deployment can take many minutes.
        _client = httpx.AsyncClient(timeout=httpx.Timeout(None, connect=5.0), limits=httpx.Limits(max_connections=None, max_keepalive_connections=20), trust_env=False)
    return _client


async def close() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


async def forward(request: Request) -> Response:
    headers = [(name, value) for name, value in request.headers.items() if name.lower() not in _HOP]
    # raw_path: an id with an encoded character arrives as it was sent.
    path = (request.scope.get("raw_path") or request.url.path.encode()).decode("latin-1").split("?")[0]
    url = f"{engine_url()}{path}" + (f"?{request.url.query}" if request.url.query else "")
    try:
        answer = await _http().send(_http().build_request(request.method, url, headers=headers, content=await request.body()), stream=True)
    except httpx.HTTPError as exc:
        logger.warning("engine: %s %s not answered: %s", request.method, request.url.path, type(exc).__name__)
        return JSONResponse({"detail": "The backend is starting or restarting. Try again in a moment."}, status_code=503)
    kept = {name: value for name, value in answer.headers.items() if name.lower() not in _HOP}
    return StreamingResponse(answer.aiter_raw(), status_code=answer.status_code, headers=kept, background=BackgroundTask(answer.aclose))


async def ready() -> bool:
    try:
        return (await _http().get(f"{engine_url()}/health", timeout=3.0)).status_code == 200
    except httpx.HTTPError:
        return False
