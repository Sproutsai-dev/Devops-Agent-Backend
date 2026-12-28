"""Copy what older versions kept in local files into MongoDB, then check that all of it is there.

Run in Devops-Agent-Backend:
    .venv/bin/python scripts/import_local_data.py              shows what would be copied, writes nothing
    .venv/bin/python scripts/import_local_data.py --apply      copies it and reads every item back

It uses the same database as the API. It only adds: a document that is already there is never changed, no local file is
changed or deleted, and running it again adds nothing twice.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

REPORTS = ROOT.parent / "Devops-Agent-Ui" / ".data" / "reports"
PDF_LINK = re.compile(r"/api/v1/reports/([a-zA-Z0-9_.-]+\.pdf)")
SHOWN = ("operators", "sessions", "projects", "chats", "messages", "runs", "approvals", "reports", "emails", "notifications", "settings",
         "chat_context", "decisions", "run_gates", "remediations", "mail_outbox", "turn_outcomes", "knowledge_docs", "graph_checkpoints", "graph_writes")


class Copy:
    """One import: what is there already, what is missing, and whether each item reads back the same."""

    def __init__(self, db: Any, apply: bool) -> None:
        self.db, self.apply = db, apply
        self.lines: list[str] = []
        self.problems: list[str] = []

    def add(self, name: str, collection: str, docs: list[dict[str, Any]]) -> None:
        """Insert the documents whose id is not there yet, and read each one back."""
        ids = [doc["id"] for doc in docs]
        there = {row["id"] for row in self.db[collection].find({"id": {"$in": ids}}, {"id": 1})}
        missing = [doc for doc in docs if doc["id"] not in there]
        if self.apply:
            for doc in missing:
                self.db[collection].insert_one({**doc, "_id": doc["id"]})
            stored = {row["id"]: row for row in self.db[collection].find({"id": {"$in": ids}}, {"_id": 0})}
            self.problems += [f"{collection} {doc['id']}: not in the database after the copy" for doc in docs if doc["id"] not in stored]
            self.problems += [f"{collection} {doc['id']}: reads back different" for doc in missing if doc["id"] in stored and stored[doc["id"]] != doc]
        done = "copied" if self.apply else "to copy"
        self.lines.append(f"{name:<22}{len(docs):>5} local {len(there):>5} already in MongoDB {len(missing):>5} {done}")


def report_docs(folder: Path) -> list[dict[str, Any]]:
    docs = []
    for path in sorted(folder.glob("*.pdf")):
        when = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()
        docs.append({
            "id": path.name, "filename": path.name, "kind": "pdf", "content_type": "application/pdf",
            "content_b64": base64.b64encode(path.read_bytes()).decode("ascii"), "run_id": "", "created_at": when, "updated_at": when,
        })
    return docs


def _same_run(stored: Any, run: dict[str, Any]) -> bool:
    if isinstance(stored, str):
        stored = json.loads(stored)
    other = (stored or {}).get("run") or {}
    keys = ("prompt", "requested_by", "workflow")
    return all(other.get(k) == run.get(k) for k in keys) and (other.get("plan") or {}).get("hash") == (run.get("plan") or {}).get("hash")


def _rename(value: Any, names: dict[str, str]) -> Any:
    """Replace values that are exactly an old run number. Text that mentions one stays as it was written."""
    if isinstance(value, dict):
        return {k: _rename(v, names) for k, v in value.items()}
    if isinstance(value, list):
        return [_rename(v, names) for v in value]
    return names.get(value, value) if isinstance(value, str) else value


def old_docs(db: Any, old: dict[str, Any]) -> tuple[dict[str, list[dict[str, Any]]], int]:
    """The rows of the old local database in today's shape. Returns them and how many runs needed another number."""
    owners: dict[str, str] = {}
    for person in old.get("operators", []):
        if not db.operators.find_one({"id": person["id"]}):
            now = db.operators.find_one({"email": person["email"]})
            if now:
                owners[person["id"]] = now["id"]
    names: dict[str, str] = {}
    for row in old["runs"]:
        run_id = row["run_id"]
        stored = db.runs.find_one({"run_id": run_id})
        if stored and not _same_run(stored.get("payload"), _rename(row["payload"]["run"], owners)):
            # Run numbers started again at R-0001 when the database changed, so this number belongs to another run now.
            names[run_id] = f"{run_id}-old"
    projects, folders = [], {}
    for row in old["projects"]:
        same_name = None if db.projects.find_one({"id": row["id"]}) else db.projects.find_one({"name": row["name"]})
        if same_name:
            folders[row["id"]] = same_name["id"]
        else:
            projects.append(row)
    names_all = {**names, **owners, **folders}
    shaped = {
        "projects": projects,
        "chats": old["chats"],
        "messages": old["messages"],
        "runs": [{"id": r["run_id"], "run_id": r["run_id"], "payload": r["payload"], "created_at": r["updated_at"], "updated_at": r["updated_at"]} for r in old["runs"]],
        "emails": old["emails"],
    }
    return {key: [_rename({**doc, "updated_at": doc.get("updated_at") or doc.get("created_at")}, names_all) for doc in docs] for key, docs in shaped.items()}, len(names)


def broken_links(db: Any) -> list[str]:
    """Chats that point at a report or a run which is not stored."""
    out = []
    files = {row["id"] for row in db.reports.find({"content_b64": {"$exists": True}}, {"id": 1})}
    for message in db.messages.find({"role": "assistant"}, {"id": 1, "chat_id": 1, "content": 1, "payload.report": 1}):
        text = f"{message.get('content') or ''} {(message.get('payload') or {}).get('report') or ''}"
        out += [f"chat {message.get('chat_id')}: report {name} is not in MongoDB" for name in sorted(set(PDF_LINK.findall(text)) - files)]
    runs = {row.get("run_id") for row in db.runs.find({}, {"run_id": 1})}
    out += [f"chat {chat['id']}: run {chat['run_id']} is not in MongoDB" for chat in db.chats.find({"run_id": {"$nin": [None, ""]}}, {"id": 1, "run_id": 1}) if chat["run_id"] not in runs]
    return out


def main(db: Any, argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--apply", action="store_true", help="write to MongoDB (without it, nothing is written)")
    parser.add_argument("--reports", type=Path, default=REPORTS, help="folder with report PDFs")
    parser.add_argument("--old-data", type=Path, help="JSON export of the old local database")
    args = parser.parse_args(argv)

    copy = Copy(db, args.apply)
    copy.add("report PDFs", "reports", report_docs(args.reports))
    if args.old_data:
        docs, renamed = old_docs(db, json.loads(args.old_data.read_text(encoding="utf-8")))
        for collection, rows in docs.items():
            copy.add(f"old {collection}", collection, rows)
        if renamed:
            copy.lines.append(f"({renamed} old runs get '-old' behind their number, because newer runs use the same number)")
    print("\n".join(copy.lines))
    print("\nIn MongoDB now:")
    for name in SHOWN:
        print(f"  {name:<20}{db[name].count_documents({}):>7}")
    links = broken_links(db)
    if links:
        print(f"\n{len(links)} links in chats lead to something that is not stored:")
        print("\n".join(f"  {line}" for line in links[:40]))
    if copy.problems:
        print("\nPROBLEMS:")
        print("\n".join(f"  {line}" for line in copy.problems))
        return 1
    print("\nDone. Every local item was read back from MongoDB." if args.apply else "\nNothing was written. Add --apply to copy.")
    return 0


if __name__ == "__main__":
    from app.store.mongo_client import connect_from_keyvault, database

    state = connect_from_keyvault()
    if not state["connected"]:
        sys.exit(f"MongoDB did not connect: {state['detail']}")
    if not state["vault_secret"]:
        # The API falls back to MONGO_URI, often a database on this computer. A copy there would look done and not be.
        sys.exit("The Key Vault database did not answer, so nothing was copied. Check the network and run this again.")
    print(f"Database: {state['database']} ({state['detail']})\n")
    sys.exit(main(database()))
