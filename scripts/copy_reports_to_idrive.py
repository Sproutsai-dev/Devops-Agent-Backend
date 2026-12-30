"""Copy the report files that are still inside MongoDB to the iDrive bucket.

Run in Devops-Agent-Backend: .venv/bin/python scripts/copy_reports_to_idrive.py          shows what would be copied
                             .venv/bin/python scripts/copy_reports_to_idrive.py --apply  copies, and reads every file back

The copy in MongoDB stays. The row only gets the place of the file in the bucket, after the file read back the same.
It is safe to repeat: a file that is already in iDrive is left alone. Nothing is deleted.
"""

from __future__ import annotations

import argparse
import base64
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.store import files  # noqa: E402

WAITING = {"content_b64": {"$type": "string", "$ne": ""}, "storage_key": {"$in": [None, ""]}}


def copy_reports(db: Any, apply: bool, say=print) -> tuple[int, int]:
    """How many files were copied (or would be), and how many failed."""
    rows = db[files.COLLECTION]
    done = failed = 0
    # Names first: the files are then read one by one.
    for found in list(rows.find(WAITING, {"id": 1}).sort("id", 1)):
        row = rows.find_one({"_id": found["_id"], **WAITING})
        if not row:
            continue
        name = str(row.get("id") or "")
        try:
            content = base64.b64decode(row["content_b64"], validate=True)
            if not apply:
                say(f"to copy  {name}  {len(content)} bytes")
                done += 1
                continue
            month = re.match(r"\d{4}-\d{2}", str(row.get("created_at") or ""))
            saved = files.move_out({k: row.get(k) for k in ("id", "content_type", "content_b64")}, f"reports/{month.group(0)}/{name}" if month else "")
            if files.read(saved) != content:
                raise files.FileStoreDown("it reads back different")
            place = {k: saved[k] for k in ("storage", "storage_bucket", "storage_key", "size", "sha256")}
            # Only when the file in the row is still the one that was copied.
            if not rows.update_one({"_id": row["_id"], "content_b64": row["content_b64"]}, {"$set": place}).matched_count:
                raise files.FileStoreDown("it changed meanwhile, run this again")
            say(f"ok       {saved['storage_key']}  {len(content)} bytes")
            done += 1
        except (RuntimeError, ValueError) as exc:
            failed += 1
            say(f"FAIL     {name}: {exc}")
    return done, failed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="copy the files; without it nothing is written")
    args = parser.parse_args()
    from dotenv import load_dotenv

    load_dotenv(Path.cwd() / ".env")
    from app.store.mongo_client import connect_from_keyvault, database

    state = connect_from_keyvault()
    # The local fallback database would hold other files, or none.
    if not state["connected"] or not state["vault_secret"]:
        print(f"Nothing was done. The database in Key Vault did not answer: {state['detail']}")
        return 1
    db = database()
    print(f"database {state['database']}, bucket {files.bucket()}")
    done, failed = copy_reports(db, args.apply)
    print(f"{done} {'copied and read back' if args.apply else 'to copy'}, {failed} failed, {db[files.COLLECTION].count_documents({'storage': 'idrive'})} report files in iDrive in total")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
