"""The engine: the Node process in engine/ that runs chats, releases and connectors.

FastAPI starts it, starts it again when it ends, and stops it with itself. It listens on this machine only; callers
reach it through app/api/gateway.py.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

ENGINE_DIR = Path(__file__).resolve().parents[1] / "engine"
BUNDLE = ENGINE_DIR / "dist" / "server.mjs"

_task: Optional[asyncio.Task] = None


def engine_url() -> str:
    return (os.environ.get("ENGINE_URL") or f"http://127.0.0.1:{os.environ.get('ENGINE_PORT') or '8848'}").rstrip("/")


def _problem() -> str:
    if not shutil.which("node"):
        return "Node.js 22 or newer is not installed or not on PATH"
    if not BUNDLE.exists():
        return f"it is not built. Run: cd {ENGINE_DIR} && npm ci && npm run build"
    return ""


async def _run() -> None:
    wait = 1.0
    while True:
        problem = _problem()
        if problem:
            logger.error("engine: not started, %s", problem)
            await asyncio.sleep(30)
            continue
        # ENGINE_PARENT: the engine ends when this process closes its stdin, also after a kill -9.
        env = {"OPS_AGENT_API_URL": "http://127.0.0.1:8847", **os.environ, "ENGINE_PARENT": "1"}
        started = asyncio.get_running_loop().time()
        process = await asyncio.create_subprocess_exec("node", str(BUNDLE), cwd=ENGINE_DIR, env=env, stdin=asyncio.subprocess.PIPE)
        try:
            code = await process.wait()
        except asyncio.CancelledError:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), 5)
            except asyncio.TimeoutError:
                process.kill()
            raise
        wait = 1.0 if asyncio.get_running_loop().time() - started > 60 else min(wait * 2, 30.0)
        logger.error("engine: ended with code %s, starting it again in %.0f s", code, wait)
        await asyncio.sleep(wait)


def wanted() -> bool:
    """On by default. Tests with fixture connectors answer from this process alone; ENGINE=on or off decides otherwise."""
    choice = os.environ.get("ENGINE", "").strip().lower()
    if choice:
        return choice in {"1", "on", "true", "yes"}
    return os.environ.get("MOCK_CONNECTORS", "").strip().lower() not in {"1", "true", "yes"}


def start() -> None:
    """With ENGINE_URL set, somebody else runs the engine."""
    global _task
    if wanted() and not os.environ.get("ENGINE_URL") and _task is None:
        _task = asyncio.get_running_loop().create_task(_run())


async def stop() -> None:
    global _task
    if _task is None:
        return
    _task.cancel()
    await asyncio.gather(_task, return_exceptions=True)
    _task = None
