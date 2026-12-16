"""Mongo connection for this API. The URI comes from Key Vault (MONGODB), never from the UI."""

from __future__ import annotations

import logging
import os
import re
from typing import Any, Optional

logger = logging.getLogger(__name__)

COLLECTIONS = {
    "users",
    "projects",
    "chats",
    "messages",
    "approvals",
    "history",
    "reports",
    "questions",
    "responses",
    "emails",
    "integrations",
    "templates",
    "settings",
    "notifications",
}

_client: Any = None
_status: dict[str, Any] = {
    "connected": False,
    "detail": "Mongo has not been contacted yet.",
    "vault_secret": "",
    "database": "",
    "product": "",
}


def status() -> dict[str, Any]:
    return dict(_status)


def _redact(text: str) -> str:
    return re.sub(r"mongodb(\+srv)?:\/\/\S+", "mongodb://(redacted)", text)


def connect_from_keyvault() -> dict[str, Any]:
    """Open the Key Vault Mongo URI and remember the client. The URI is never logged."""
    global _client, _status
    from app.secrets.vault import vault

    # Console rows use MONGO_DB. The URI's own database name is reported separately.
    database = os.environ.get("MONGO_DB") or "ops_agent"
    value, secret_name = vault.read_vault("MONGODB")
    if not value or not secret_name:
        _status = {
            "connected": False,
            "detail": "MONGODB is not in Key Vault.",
            "vault_secret": "",
            "database": database,
            "product": "",
        }
        logger.info("database missing mongo reason=MONGODB is not in Key Vault")
        return status()
    try:
        from pymongo import MongoClient

        client = MongoClient(value, serverSelectionTimeoutMS=8000, connectTimeoutMS=8000)
        client.admin.command("ping")
        # A URI with no database path has no default. The driver then calls that database "test".
        try:
            product = client.get_default_database().name
        except Exception:
            product = "test"
        _client = client
        _status = {
            "connected": True,
            "detail": "Connected with the Key Vault MONGODB secret.",
            "vault_secret": secret_name,
            "database": database,
            "product": product,
        }
        logger.info(
            "database connected mongo vault_secret=%s console=%s product=%s",
            secret_name,
            database,
            product,
        )
    except Exception as exc:
        _client = None
        _status = {
            "connected": False,
            "detail": _redact(str(exc)),
            "vault_secret": secret_name,
            "database": database,
            "product": "",
        }
        logger.info("database connection failed mongo vault_secret=%s error=%s detail=%s", secret_name, type(exc).__name__, _redact(str(exc)))
    return status()


def database():
    """The console database, after connect_from_keyvault. None when Key Vault Mongo is down."""
    if _client is None:
        return None
    return _client[_status.get("database") or "ops_agent"]


def upsert(collection: str, doc_id: str, doc: dict[str, Any]) -> bool:
    db = database()
    if db is None or collection not in COLLECTIONS:
        return False
    payload = {**doc, "id": doc_id}
    db[collection].update_one({"id": doc_id}, {"$set": payload}, upsert=True)
    return True


def get_doc(collection: str, doc_id: str) -> Optional[dict[str, Any]]:
    db = database()
    if db is None or collection not in COLLECTIONS:
        return None
    row = db[collection].find_one({"id": doc_id})
    if not row:
        return None
    row.pop("_id", None)
    return row


def list_docs(collection: str) -> list[dict[str, Any]]:
    db = database()
    if db is None or collection not in COLLECTIONS:
        return []
    rows = []
    for row in db[collection].find({}).sort("updated_at", -1):
        row.pop("_id", None)
        rows.append(row)
    return rows


def remove_doc(collection: str, doc_id: str) -> bool:
    db = database()
    if db is None or collection not in COLLECTIONS:
        return False
    db[collection].delete_one({"id": doc_id})
    return True
