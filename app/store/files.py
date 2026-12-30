"""Report files (PDF, DOCX, Markdown and any other document) live in the iDrive e2 bucket, not in MongoDB.

MongoDB keeps one row per file in ``reports``: its name, type, size, run and where it is in the bucket. Chats stay in MongoDB.
The bucket is private. No file gets a public address: the API reads it and the console hands it to a signed-in person.
The access key and its secret come from Key Vault only and are never logged.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import os
import re
import threading
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

COLLECTION = "reports"
# The Key Vault names. IDRIVE_ACCESS_KEY_SECRET_NAME and IDRIVE_SECRET_KEY_SECRET_NAME name other ones.
ACCESS_KEY_NAME = "IDRIVE_E2_ACCESS_KEY"
SECRET_KEY_NAME = "IDRIVE_E2_SECRET_KEY"
ENDPOINT_NAME = "IDRIVE_E2_ENDPOINT"
_DEFAULT_BUCKET = "devops-agent"
_DEFAULT_REGION = "us-west-2"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}")

_lock = threading.Lock()
_client: Any = None


class FilesNotSetUp(RuntimeError):
    """iDrive has no keys. Trying the same again cannot help."""


class FileStoreDown(RuntimeError):
    """iDrive refused or did not answer."""


class BadFile(ValueError):
    """The name or the content is not a file."""


def _setting(name: str, default: str) -> str:
    return (os.environ.get(name) or "").strip() or default


def bucket() -> str:
    return _setting("IDRIVE_BUCKET", _DEFAULT_BUCKET)


def endpoint() -> str:
    """IDRIVE_ENDPOINT, else the address in Key Vault, else the public address of the region."""
    from app.secrets.vault import vault

    url = _setting("IDRIVE_ENDPOINT", "") or (vault.read_vault(ENDPOINT_NAME)[0] or "").strip()
    url = (url or f"https://s3.{_setting('IDRIVE_REGION', _DEFAULT_REGION)}.idrivee2.com").rstrip("/")
    url = url if "://" in url else f"https://{url}"
    if not url.startswith("https://"):
        raise FilesNotSetUp("the iDrive endpoint must be an https address")
    return url


def region(url: str) -> str:
    """The region a request is signed for: the one in the address, when it names one."""
    named = re.fullmatch(r"https://s3\.([a-z]+-[a-z]+-\d+)\.idrivee2\.com", url)
    return _setting("IDRIVE_REGION", named.group(1) if named else _DEFAULT_REGION)


def _names() -> tuple[str, str]:
    return _setting("IDRIVE_ACCESS_KEY_SECRET_NAME", ACCESS_KEY_NAME), _setting("IDRIVE_SECRET_KEY_SECRET_NAME", SECRET_KEY_NAME)


def _s3() -> Any:
    """The iDrive client, made once. A missing key is not remembered, so a secret added later is found."""
    global _client
    with _lock:
        if _client is not None:
            return _client
        import boto3
        from botocore.config import Config

        from app.secrets.vault import refusal, vault

        access_name, secret_name = _names()
        access, _ = vault.read_vault(access_name)
        secret, _ = vault.read_vault(secret_name) if access else (None, None)
        if not access or not secret:
            refused = refusal()
            if refused:
                raise FileStoreDown(f"the iDrive keys could not be read from Key Vault ({refused})")
            raise FilesNotSetUp(f"the iDrive key {(secret_name if access else access_name).replace('_', '-')} is not in Key Vault")
        url = endpoint()
        _client = boto3.client(
            "s3",
            endpoint_url=url,
            region_name=region(url),
            aws_access_key_id=access.strip(),
            aws_secret_access_key=secret.strip(),
            config=Config(
                signature_version="s3v4",
                connect_timeout=10,
                read_timeout=60,
                retries={"max_attempts": 3, "mode": "standard"},
                s3={"addressing_style": "path"},
                # Newer boto3 adds AWS-only checksums by default, which other S3 services can refuse. Content-MD5 is sent instead.
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )
        return _client


def _call(what: str, operation: str, **args: Any) -> Any:
    global _client
    from botocore.exceptions import BotoCoreError, ClientError

    client = _s3()
    try:
        return getattr(client, operation)(Bucket=bucket(), **args)
    except ClientError as exc:
        code = str((exc.response.get("Error") or {}).get("Code") or "")
        if code in {"InvalidAccessKeyId", "SignatureDoesNotMatch", "AccessDenied", "403"}:
            # The key may have been replaced in Key Vault. The next call reads it again.
            with _lock:
                _client = None
        logger.warning("idrive %s failed bucket=%s code=%s", what, bucket(), code)
        raise FileStoreDown(f"iDrive refused to {what} the file ({code or 'no reason given'})") from None
    except BotoCoreError as exc:
        logger.warning("idrive %s failed bucket=%s error=%s", what, bucket(), type(exc).__name__)
        raise FileStoreDown(f"iDrive did not {what} the file ({type(exc).__name__})") from None


def move_out(doc: dict[str, Any], storage_key: str = "") -> dict[str, Any]:
    """Upload the file inside ``doc`` and return the row for MongoDB, without the file. A row without a file is unchanged.

    ``storage_key`` is where an earlier version of the same file is, so a new version replaces it.
    """
    if "content_b64" not in doc:
        return doc
    name = str(doc.get("id") or "")
    if not _NAME.fullmatch(name):
        raise BadFile("the file name is not allowed")
    try:
        content = base64.b64decode(doc["content_b64"], validate=True)
    except (binascii.Error, TypeError, ValueError):
        raise BadFile("the file content is not base64") from None
    if not content:
        raise BadFile("the file is empty")
    key = storage_key or f"reports/{datetime.now(timezone.utc):%Y-%m}/{name}"
    _call(
        "save", "put_object",
        Key=key,
        Body=content,
        ContentType=str(doc.get("content_type") or "application/octet-stream"),
        ContentMD5=base64.b64encode(hashlib.md5(content, usedforsecurity=False).digest()).decode("ascii"),
    )
    logger.info("idrive file saved name=%s bytes=%s", name, len(content))
    row = {k: v for k, v in doc.items() if k != "content_b64"}
    return {**row, "storage": "idrive", "storage_bucket": bucket(), "storage_key": key, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}


def read(row: dict[str, Any]) -> bytes | None:
    """The bytes of one stored file. A file saved before iDrive was used is still inside its MongoDB row."""
    if row.get("storage_key"):
        return _call("read", "get_object", Key=str(row["storage_key"]))["Body"].read()
    encoded = row.get("content_b64")
    return base64.b64decode(encoded) if isinstance(encoded, str) and encoded else None


def delete(rows: list[dict[str, Any]]) -> None:
    """Remove the files of rows that are being removed."""
    for row in rows:
        if row.get("storage_key"):
            _call("delete", "delete_object", Key=str(row["storage_key"]))


def log_status() -> None:
    """One startup line: whether report files can be saved. No key is included."""
    try:
        _call("list", "list_objects_v2", MaxKeys=1)
        logger.info("idrive ready bucket=%s endpoint=%s", bucket(), _s3().meta.endpoint_url)
    except (FilesNotSetUp, FileStoreDown) as exc:
        logger.warning("idrive NOT ready, report files cannot be saved: %s", exc)
