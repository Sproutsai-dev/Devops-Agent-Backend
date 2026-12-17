"""Mail outbox: every message is written first, then delivered by a worker with retries.

A failed send stays in the outbox with its error, so an approval mail is never silently lost.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.decide.store import DocStore, default_store, now_iso

logger = logging.getLogger(__name__)

COLLECTION = "mail_outbox"
MAX_ATTEMPTS = 5
_TEMPLATES = Environment(
    loader=FileSystemLoader(str(Path(__file__).parent / "templates")),
    autoescape=select_autoescape(["html", "j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def render(template: str, **values: Any) -> str:
    return _TEMPLATES.get_template(template).render(**values)


class Outbox:
    def __init__(self, store: Optional[DocStore] = None, sender: Optional[Callable[..., None]] = None) -> None:
        self._store = store
        self._sender = sender
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def store(self) -> DocStore:
        return self._store or default_store()

    def _send(self, to: str, subject: str, text: str, html: Optional[str]) -> None:
        if self._sender is not None:
            self._sender(to, subject, text, html)
            return
        from app.notify.mail import send_mail

        send_mail(to, subject, text, html)

    def enqueue(self, to: str, subject: str, text: str, html: Optional[str] = None, kind: str = "", ref: str = "") -> dict[str, Any]:
        mail_id = self.store.next_id("M")
        return self.store.put(
            COLLECTION,
            mail_id,
            {"to": to, "subject": subject, "text": text, "html": html or "", "kind": kind, "ref": ref, "state": "pending", "attempts": 0, "next_at": now_iso(), "error": ""},
        )

    def deliver_pending(self, now: Optional[datetime] = None) -> int:
        now = now or datetime.now(timezone.utc)
        sent = 0
        for mail in self.store.find(COLLECTION, {"state": "pending"}, sort_key="next_at", limit=50):
            if str(mail.get("next_at") or "") > now.isoformat():
                continue
            if not self.store.claim(COLLECTION, mail["id"], {"state": "pending", "attempts": mail.get("attempts", 0)}, {"state": "sending"}):
                continue
            attempts = int(mail.get("attempts") or 0) + 1
            try:
                self._send(mail["to"], mail["subject"], mail["text"], mail.get("html") or None)
            except Exception as exc:
                failed = attempts >= MAX_ATTEMPTS
                backoff = timedelta(seconds=min(900, 30 * 2 ** (attempts - 1)))
                self.store.claim(
                    COLLECTION,
                    mail["id"],
                    {"state": "sending"},
                    {"state": "failed" if failed else "pending", "attempts": attempts, "error": str(exc)[:300], "next_at": (now + backoff).isoformat()},
                )
                logger.info("mail outbox send failed id=%s attempt=%s", mail["id"], attempts)
                continue
            self.store.claim(COLLECTION, mail["id"], {"state": "sending"}, {"state": "sent", "attempts": attempts, "sent_at": now_iso(), "error": ""})
            sent += 1
        return sent

    def start(self, interval: float = 10.0) -> None:
        if self._thread and self._thread.is_alive():
            return

        def loop() -> None:
            while not self._stop.wait(interval):
                try:
                    self.deliver_pending()
                except Exception as exc:  # keep the worker alive
                    logger.info("mail outbox worker error=%s", type(exc).__name__)

        self._thread = threading.Thread(target=loop, name="mail-outbox", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()


_outbox: Optional[Outbox] = None


def get_outbox() -> Outbox:
    global _outbox
    if _outbox is None:
        _outbox = Outbox()
    return _outbox


def set_outbox(outbox: Optional[Outbox]) -> None:
    global _outbox
    _outbox = outbox
