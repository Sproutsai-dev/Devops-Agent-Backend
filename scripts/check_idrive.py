"""Check the report bucket: save one small file, read it back, see that the public cannot open it, delete it.

Run in Devops-Agent-Backend: .venv/bin/python scripts/check_idrive.py
It uses the .env of the folder it is run in. No key is printed, and no other file, MongoDB or setting is touched.
"""

from __future__ import annotations

import base64
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(Path.cwd() / ".env")

import httpx  # noqa: E402

from app.store import files  # noqa: E402

CONTENT = b"connection test"


def main() -> int:
    row = None
    failed = False
    name = f"connection-test-{secrets.token_hex(4)}.txt"
    try:
        client = files._s3()
        address = client.meta.endpoint_url
        print(f"bucket {files.bucket()} at {address}, region {client.meta.region_name}")
        row = files.move_out({"id": name, "content_type": "text/plain", "content_b64": base64.b64encode(CONTENT).decode()})
        print(f"ok   saved {row['storage_key']}")
        if files.read(row) != CONTENT:
            raise RuntimeError("the file reads back different")
        print("ok   read back the same")
        status = httpx.get(f"{address}/{files.bucket()}/{row['storage_key']}", timeout=20).status_code
        if status == 200:
            raise RuntimeError("the file opens without a login: the bucket is public")
        print(f"ok   closed to the public (HTTP {status})")
    except (RuntimeError, httpx.HTTPError) as exc:
        failed = True
        print(f"FAIL {exc}")
    if row:
        try:
            files.delete([row])
            print("ok   deleted the test file")
        except RuntimeError as exc:
            failed = True
            print(f"FAIL {row['storage_key']} was not deleted: {exc}")
    print("iDrive does not work yet" if failed else "iDrive is ready")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
