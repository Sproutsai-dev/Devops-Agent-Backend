"""VM private keys live in the creds folder. Key Vault is not a PEM store.

The key text is never logged. Callers receive the file contents only to open SSH.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

# app/secrets/pems.py -> secrets -> app -> backend repo -> agents/creds
_DEFAULT_DIR = Path(__file__).resolve().parents[3] / "creds"


def creds_dir() -> Path:
    """Folder of *.pem files. CREDS_DIR or VM_PEM_DIR overrides the workspace creds folder."""
    configured = (os.environ.get("CREDS_DIR") or os.environ.get("VM_PEM_DIR") or "").strip()
    return Path(configured) if configured else _DEFAULT_DIR


def list_pem_files() -> list[str]:
    """File names only. Missing folder returns an empty list."""
    folder = creds_dir()
    if not folder.is_dir():
        return []
    return sorted(path.name for path in folder.glob("*.pem") if path.is_file())


def _preferred_name() -> str:
    """Staging uses the test DB key. Production uses the prod DB key."""
    env = (os.environ.get("OPS_ENV") or "staging").lower()
    if env.startswith("prod"):
        return "sprouts-prod-db_key.pem"
    return "sprouts-test-db_key.pem"


def pem_file() -> Path | None:
    """The PEM this process will use for VM SSH, if the file is on disk."""
    folder = creds_dir()
    explicit = (os.environ.get("VM_PEM_FILE") or "").strip()
    if explicit:
        path = Path(explicit)
        return path if path.is_file() else None
    preferred = folder / _preferred_name()
    if preferred.is_file():
        return preferred
    files = list(folder.glob("*.pem")) if folder.is_dir() else []
    return files[0] if files else None


def read_pem(name: str | None = None) -> str:
    """PEM text for SSH. A name must be a file in the creds folder, never a path."""
    if name:
        # Basename only, so a question cannot point SSH at a key outside creds/.
        filename = Path(name).name
        path = creds_dir() / filename
        if path.suffix != ".pem" or not path.is_file():
            return ""
        return path.read_text()
    path = pem_file()
    if not path:
        return ""
    return path.read_text()


def log_pem_inventory() -> None:
    """Log which PEM file loaded and the tag on every file. Never log the key."""
    folder = creds_dir()
    names = list_pem_files()
    chosen = pem_file()
    from app.fleet.machines import tagged_inventory

    tagged = ", ".join(
        f"{item['pem']}[{','.join(item['tags'])}]" for item in tagged_inventory(names)
    )
    if chosen:
        logger.info("pem loaded file=%s dir=%s tagged=%s", chosen.name, folder, tagged)
        return
    logger.info("pem missing dir=%s reason=no .pem file in the creds folder tagged=%s", folder, tagged)
