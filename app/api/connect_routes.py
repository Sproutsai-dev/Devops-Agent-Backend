"""Connected accounts, for the engine only (x-ops-* headers). The engine lets admins through and builds the addresses."""

from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, Body, Depends, HTTPException

from app.connect import accounts


def build_router(prefix: str, current_principal: Callable[..., Any]) -> APIRouter:
    router = APIRouter(prefix=f"{prefix}/internal/connect")

    def admin(principal: Any = Depends(current_principal)) -> Any:
        if principal.role != "admin":
            raise HTTPException(403, "admin only")
        return principal

    def run(work: Callable[[], Any]) -> Any:
        try:
            return work()
        except accounts.Refused as exc:
            raise HTTPException(exc.status, exc.detail) from None

    def known(pid: str, among: tuple[str, ...] = tuple(accounts.NAMES)) -> str:
        if pid not in among:
            raise HTTPException(404, "unknown provider")
        return pid

    @router.get("")
    def cards(_who: Any = Depends(admin)):
        return {"accounts": accounts.cards()}

    @router.get("/{pid}/token")
    def token(pid: str, _who: Any = Depends(admin)):
        """For the engine's own calls to GitHub and Azure. It never passes this on to a browser."""
        return {"token": accounts.access_token(known(pid, ("github", "azure")))}

    @router.get("/{pid}/check")
    def check(pid: str, _who: Any = Depends(admin)):
        return accounts.check(known(pid, ("gcp",)))

    @router.post("/{pid}/app")
    def app(pid: str, body: dict[str, Any] = Body(...), _who: Any = Depends(admin)):
        run(lambda: accounts.save_app(known(pid), body))
        return {"ok": True}

    @router.post("/{pid}/start")
    def start(pid: str, body: dict[str, str] = Body(default={}), who: Any = Depends(admin)):
        if known(pid) == "aws":
            return run(lambda: accounts.aws_start(who.user_id))
        return {"url": run(lambda: accounts.start(pid, who.user_id, body.get("redirect_uri") or ""))}

    @router.post("/{pid}/finish")
    def finish(pid: str, body: dict[str, str] = Body(...), who: Any = Depends(admin)):
        run(lambda: accounts.finish(known(pid, accounts.OAUTH), who.user_id, body))
        return {"ok": True}

    @router.post("/aws/poll")
    def poll(who: Any = Depends(admin)):
        return run(lambda: accounts.aws_poll(who.user_id))

    @router.post("/aws/role")
    def role(body: dict[str, str] = Body(...), who: Any = Depends(admin)):
        run(lambda: accounts.aws_choose(who.user_id, body.get("account") or "", body.get("role") or ""))
        return {"ok": True}

    @router.post("/github/paste")
    def paste(body: dict[str, str] = Body(...), who: Any = Depends(admin)):
        run(lambda: accounts.paste_github(body.get("token") or "", who.user_id))
        return {"ok": True}

    @router.post("/{pid}/disconnect")
    def disconnect(pid: str, _who: Any = Depends(admin)):
        accounts.disconnect(known(pid))
        return {"ok": True}

    return router
