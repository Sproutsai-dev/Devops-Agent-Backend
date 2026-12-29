"""Show how the records in MongoDB are connected, and add the links that are missing.

Run in Devops-Agent-Backend:
    .venv/bin/python scripts/link_records.py              counts the missing links, writes nothing
    .venv/bin/python scripts/link_records.py --apply      adds them
    .venv/bin/python scripts/link_records.py --id R-0042  lists every record connected to this one

It uses the same database as the API. It only adds to the field ``links``; nothing else in a record changes. The API does
the same at its start (LINK_RECORDS=off turns that off), so this is for looking first and for checking afterwards.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.store.links import dangling, link_existing, related  # noqa: E402


def main(db: Any, argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--apply", action="store_true", help="write the missing links (without it, nothing is written)")
    parser.add_argument("--id", default="", help="list the records connected to this one")
    args = parser.parse_args(argv)

    if args.id:
        found = related(db, args.id, brief=True)
        if not found:
            print(f"No record has the id {args.id}.")
            return 1
        for name, rows in found["related"].items():
            print(f"{name} ({len(rows)}): {', '.join(row['id'] for row in rows)}")
        if found["missing"]:
            print(f"named but not stored: {', '.join(found['missing'])}")
        return 0

    before = link_existing(db, apply=args.apply)
    print(f"{'':<20}{'records':>8}{'to link':>9}{'links':>8}")
    for name, row in before.items():
        if row["records"]:
            print(f"{name:<20}{row['records']:>8}{row['to_link']:>9}{row['links']:>8}")
    lost = dangling(db)
    if lost:
        print("\nLinks to a record that is not stored (deleted, or from before everything was kept):")
        for pair, n in lost.most_common():
            print(f"  {pair:<40}{n:>6}")
    if not args.apply:
        print("\nNothing was written. Add --apply to add the links.")
        return 0
    left = sum(row["to_link"] for row in link_existing(db, apply=False).values())
    print(f"\nDone. {left} records still miss a link." if left else "\nDone. Every record has its links.")
    return 1 if left else 0


if __name__ == "__main__":
    from app.store.mongo_client import connect_from_keyvault, database

    state = connect_from_keyvault()
    if not state["connected"]:
        sys.exit(f"MongoDB did not connect: {state['detail']}")
    print(f"Database: {state['database']} ({state['detail']})\n")
    sys.exit(main(database()))
