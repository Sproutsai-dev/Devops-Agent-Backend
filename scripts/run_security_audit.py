"""Run the security audit once from a terminal and save its report where the agent saves it: the findings in MongoDB, the PDF in iDrive.

Run in Devops-Agent-Backend: .venv/bin/python scripts/run_security_audit.py --out /tmp/audit
Needs node and engine/node_modules (cd engine && npm ci). It starts its own API on a free local port, without the pollers,
the outbox and the other work of a real start, so an agent that already runs is not disturbed. The audit only reads.
From another checkout, name the settings: --env /path/.env --keyfile /path/keyfile.json --pem-dir /path/creds
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

ENGINE = """
import { writeFileSync } from "node:fs";
const { consoleAudit } = await import("./lib/audit/console.ts");
let last = "";
const onProgress = ({ summary, percent }) => { if (summary !== last) console.log(`${percent}% ${(last = summary)}`); };
const result = await consoleAudit({ scope: process.env.AUDIT_SCOPE, target: process.env.AUDIT_TARGET, onProgress });
writeFileSync(process.env.AUDIT_RESULT, JSON.stringify(result, null, 1), { mode: 0o600 });
process.exit(result.ok ? 0 : 1);
"""


def main() -> int:
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--env", type=Path, default=ROOT / ".env")
    args.add_argument("--keyfile", type=Path)
    args.add_argument("--pem-dir", type=Path, default=ROOT.parent / "creds")
    args.add_argument("--scope", default="all")
    args.add_argument("--target", default="")
    args.add_argument("--out", type=Path, required=True, help="folder for a copy of the PDF, the findings and the text")
    given = args.parse_args()

    from dotenv import load_dotenv

    load_dotenv(given.env)
    os.environ["OPS_ENV_FILE"] = str(given.env.resolve())
    if given.keyfile:
        os.environ["AZURE_KEYFILE_PATH"] = str(given.keyfile.resolve())
    os.environ["VM_PEM_DIR"] = str(given.pem_dir.resolve())
    os.environ["OPS_INTERNAL_TOKEN"] = secrets.token_hex(24)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    os.environ["OPS_AGENT_API_URL"] = f"http://127.0.0.1:{port}"

    import httpx
    import uvicorn

    from app.main import app, log_database_connection, require_database

    log_database_connection()
    require_database()
    # lifespan off: no poller, outbox, engine or repair of old records.
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"))
    threading.Thread(target=server.run, daemon=True).start()
    end = time.time() + 30
    while not server.started and time.time() < end:
        time.sleep(0.1)
    if not server.started:
        print("The local API did not start.")
        return 1

    given.out.mkdir(parents=True, exist_ok=True)
    result = given.out / "result.json"
    env = {**os.environ, "AUDIT_SCOPE": given.scope, "AUDIT_TARGET": given.target, "AUDIT_RESULT": str(result.resolve())}
    node = shutil.which("node") or "node"
    code = subprocess.call([node, "--no-warnings", "--import", "./tests/support/resolve-ts.mjs", "--input-type=module", "-e", ENGINE], cwd=ROOT / "engine", env=env)
    if result.exists():
        summary = json.loads(result.read_text())["summary"]
        (given.out / "summary.txt").write_text(summary)
        if "PDF report: " in summary:
            name = summary.split("PDF report: ")[1].split()[0].rsplit("/", 1)[1]
            headers = {"x-ops-token": os.environ["OPS_INTERNAL_TOKEN"], "x-ops-role": "admin", "x-ops-user": "console"}
            answer = httpx.get(f"{os.environ['OPS_AGENT_API_URL']}/api/v1/internal/files/{name}", headers=headers, timeout=60)
            answer.raise_for_status()
            (given.out / name).write_bytes(answer.content)
            print(f"The PDF {name} is saved and reads back, {len(answer.content)} bytes.")
        print(summary.split("\n")[0])
    server.should_exit = True
    return code


if __name__ == "__main__":
    sys.exit(main())
