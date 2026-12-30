"""Mongo connection for this API. The URI comes from Key Vault (MONGODB), never from the UI."""

from __future__ import annotations

import logging
import os
import re
from typing import Any, Optional

from app.store.links import links_of, with_links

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
    from app.secrets.vault import refusal, vault

    # Console rows use MONGO_DB. The URI's own database name is reported separately.
    database = os.environ.get("MONGO_DB") or "ops_agent"
    value, secret_name = vault.read_vault("MONGODB")
    if value and secret_name:
        opened = _open_client(value)
        if opened is not None:
            client, product = opened
            _client = client
            _status = {
                "connected": True,
                "detail": "Connected with the Key Vault MONGODB secret.",
                "vault_secret": secret_name,
                "database": database,
                "product": product,
            }
            logger.info(
                "database connected mongo source=keyvault vault_secret=%s console=%s product=%s",
                secret_name,
                database,
                product,
            )
            return status()
        logger.info("database keyvault mongo unreachable vault_secret=%s", secret_name)
        problem = "The MONGODB secret in Key Vault did not connect"
    else:
        # A vault that refused the read says nothing about the secret, so the two are told apart.
        refused = refusal()
        problem = f"Key Vault could not be read ({refused})" if refused else "MONGODB is not in Key Vault"
        logger.info("database missing mongo reason=%s", problem)
    # Logic block: one console database. When the vault secret is missing, use MONGO_URI.
    from app.config import get_settings

    fallback = os.environ.get("MONGO_URI") or get_settings().mongo_uri
    opened = _open_client(fallback) if fallback else None
    if opened is None:
        _client = None
        _status = {
            "connected": False,
            "detail": f"{problem} and MONGO_URI " + ("did not connect." if fallback else "is empty."),
            "vault_secret": secret_name or "",
            "database": database,
            "product": "",
        }
        logger.info("database connection failed mongo source=environment")
        return status()
    client, product = opened
    _client = client
    _status = {
        "connected": True,
        "detail": "Connected with MONGO_URI.",
        "vault_secret": "",
        "database": database,
        "product": product,
    }
    logger.info("database connected mongo source=environment console=%s product=%s", database, product)
    return status()


def _open_client(uri: str):
    """Ping one Mongo URI. The URI itself is never logged."""
    try:
        from pymongo import MongoClient

        client = MongoClient(uri, serverSelectionTimeoutMS=8000, connectTimeoutMS=8000)
        client.admin.command("ping")
        # A URI with no database path has no default. The driver then calls that database "test".
        try:
            product = client.get_default_database().name
        except Exception:
            product = "test"
        return client, product
    except Exception as exc:
        logger.info("database ping failed error=%s detail=%s", type(exc).__name__, _redact(str(exc)))
        return None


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
    db[collection].update_one({"id": doc_id}, with_links(collection, {"$set": payload}), upsert=True)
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


# Console rows the UI used to open itself. Password hashes stay in operators and are not on the store list.
CONSOLE_COLLECTIONS = {
    "operators",
    "sessions",
    "operator_requests",
    "projects",
    "chats",
    "messages",
    "runs",
    "settings",
    "emails",
    "approval_tokens",
    "reports",
    "deployments",
    "security_audits",
}


def _scalar(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise ValueError("value")


def clean_filter(raw: Any) -> dict[str, Any]:
    """Equality and $in only. Operators that could rewrite the query are refused."""
    if not isinstance(raw, dict):
        raise ValueError("filter")
    cleaned: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key or key.startswith("$") or "\x00" in key:
            raise ValueError("field")
        if isinstance(value, dict):
            if set(value) != {"$in"} or not isinstance(value.get("$in"), list) or len(value["$in"]) > 200:
                raise ValueError("operator")
            cleaned[key] = {"$in": [_scalar(item) for item in value["$in"]]}
            continue
        cleaned[key] = _scalar(value)
    return cleaned


def clean_fields(raw: Any) -> dict[str, Any]:
    """Plain fields for $set. Nested objects are kept; query operators are not."""
    if not isinstance(raw, dict):
        raise ValueError("fields")
    fields: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key or key.startswith("$") or "\x00" in key:
            raise ValueError("field")
        fields[key] = value
    return fields


def find_docs(collection: str, filt: dict[str, Any], sort: dict[str, Any] | None, limit: int) -> list[dict[str, Any]]:
    db = database()
    if db is None:
        raise RuntimeError("mongo down")
    cursor = db[collection].find(filt)
    if sort:
        cursor = cursor.sort([(key, direction) for key, direction in sort.items()])
    if limit:
        cursor = cursor.limit(limit)
    rows = []
    for row in cursor:
        row.pop("_id", None)
        rows.append(row)
    return rows


def insert_doc(collection: str, doc: dict[str, Any]) -> None:
    from datetime import datetime, timezone

    db = database()
    if db is None:
        raise RuntimeError("mongo down")
    now = datetime.now(timezone.utc).isoformat()
    body = {**doc, "created_at": doc.get("created_at") or now, "updated_at": doc.get("updated_at") or now}
    if doc.get("id"):
        body["_id"] = doc["id"]
    links = links_of(collection, body)
    if links:
        body["links"] = links
    db[collection].insert_one(body)


def patch_docs(collection: str, filt: dict[str, Any], fields: dict[str, Any]) -> int:
    from datetime import datetime, timezone

    db = database()
    if db is None:
        raise RuntimeError("mongo down")
    fields = {**fields, "updated_at": datetime.now(timezone.utc).isoformat()}
    result = db[collection].update_many(filt, with_links(collection, {"$set": fields}))
    return int(result.matched_count)


def remove_docs(collection: str, filt: dict[str, Any]) -> int:
    db = database()
    if db is None:
        raise RuntimeError("mongo down")
    result = db[collection].delete_many(filt)
    return int(result.deleted_count)


def count_docs(collection: str, filt: dict[str, Any]) -> int:
    db = database()
    if db is None:
        raise RuntimeError("mongo down")
    return int(db[collection].count_documents(filt))
