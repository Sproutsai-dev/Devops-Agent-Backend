"""Cross-site write protection and role helpers.

Refuse state-changing requests that send Sec-Fetch-Site with a value other than
same-origin or none. Do not compare Origin with Host (proxy-safe).
"""

from __future__ import annotations

import os

from fastapi import HTTPException, Request


def _console_origins() -> set[str]:
    configured = (os.environ.get("CONSOLE_URL") or "http://127.0.0.1:3847").rstrip("/")
    return {configured, "http://127.0.0.1:3847", "http://localhost:3847"}


def check_csrf(request: Request) -> None:
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    # The operations console is a different port, so the browser marks those writes cross-site.
    origin = (request.headers.get("origin") or "").rstrip("/")
    if origin in _console_origins():
        return
    site = request.headers.get("sec-fetch-site")
    if site is None:
        return
    if site not in {"same-origin", "none"}:
        raise HTTPException(status_code=403, detail="cross-site write refused")


def client_ip(request: Request) -> str:
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "")
