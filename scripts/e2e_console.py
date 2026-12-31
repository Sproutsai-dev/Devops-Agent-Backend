"""The frontend, this API and the engine together, as they run on the server. Nothing real is reached.

The frontend process gets one setting, the address of this API, and no password, token or service address. Needs node,
the engine bundle (cd engine && npm run build) and a built Devops-Agent-Ui beside this folder (npx next build).
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import time

import e2e_deploy_api as base  # sets the test environment before app is imported

import boto3  # noqa: E402
import httpx  # noqa: E402
import mongomock  # noqa: E402
from moto import mock_aws  # noqa: E402

TOKEN = "internal-token-for-this-test-only"
SDLC = "test-token-for-the-deploy-api-0001"
EDGE = "test-token-for-a-sub-agent"
UI_DIR = os.path.join(os.path.dirname(base.ROOT), "Devops-Agent-Ui")
UI = "http://127.0.0.1:8853"
API = f"http://127.0.0.1:{base.PORT}"
failures = 0


def check(name, fn):
    global failures
    try:
        fn()
        print(f"ok   {name}", flush=True)
    except Exception as exc:
        failures += 1
        print(f"FAIL {name}: {type(exc).__name__} {exc}", flush=True)


def same(got, want):
    assert got == want, f"got {got!r}, want {want!r}"


def until(fn, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        if fn():
            return
        time.sleep(0.2)
    raise AssertionError("it did not happen in time")


def main():
    node = shutil.which("node")
    jenkins = subprocess.Popen([node, "tests/support/fake-jenkins-server.mjs"], cwd=os.path.join(base.ROOT, "engine"), stdout=subprocess.PIPE, text=True)
    address = jenkins.stdout.readline().strip()
    for key in [k for k in os.environ if k.startswith(("JENKINS", "PROMETHEUS", "GRAFANA", "AWS_", "LLM_"))]:
        os.environ.pop(key)
    os.environ.update({
        "ENGINE": "on", "ENGINE_PORT": "8852", "OPS_AGENT_API_URL": API, "OPS_INTERNAL_TOKEN": TOKEN, "OPS_JWT_SECRET": "jwt-secret-for-this-test-only", "SDLC_AGENT_TOKEN": SDLC,
        "NODE_AGENT_TOKEN": EDGE, "JENKINS_URL": address, "JENKINS_USER": "ci", "JENKINS_ADMIN_TOKEN": "test-only", "PROMETHEUS_URL": address,
        "APP_PUBLIC_URL": UI, "API_PUBLIC_URL": API,
    })
    import app.store.mongo_client as mongo

    database = mongomock.MongoClient()["ops_agent"]
    mongo.database = lambda: database
    server, thread = base.start()
    import app.main as backend

    backend.database = mongo.database
    # One database for everything, in place of the lists of the deploy test.
    backend.find_docs, backend.insert_doc, backend.patch_docs = mongo.find_docs, mongo.insert_doc, mongo.patch_docs
    backend.remove_docs = mongo.remove_docs
    # A bucket in memory, in place of iDrive.
    import app.store.files as files

    bucket = mock_aws()
    bucket.start()
    files._client = boto3.client("s3", region_name="us-west-2", aws_access_key_id="test", aws_secret_access_key="test")
    files._client.create_bucket(Bucket=files.bucket(), CreateBucketConfiguration={"LocationConstraint": "us-west-2"})
    # The frontend's whole environment. Nothing of this process is inherited.
    ui = subprocess.Popen([node, "node_modules/next/dist/bin/next", "start", "-H", "127.0.0.1", "-p", UI.rsplit(":", 1)[1]], cwd=UI_DIR, env={"PATH": os.environ["PATH"], "OPS_AGENT_API_URL": API}, stdout=subprocess.DEVNULL)
    web = httpx.Client(base_url=UI, timeout=90, trust_env=False)
    api = httpx.Client(base_url=API, timeout=90, trust_env=False)

    def up(client, path):
        try:
            return client.get(path).status_code == 200
        except httpx.HTTPError:
            return False

    try:
        check("the API reports ready once the engine answers", lambda: until(lambda: up(api, "/ready")))
        check("the frontend serves its pages", lambda: until(lambda: up(web, "/login")))

        def guest():
            for client in (web, api):
                for path in ("me", "chats", "runs", "connectors", "fleet", "settings/llm", "health/services", "azure/resources"):
                    same(client.get(f"/api/v1/{path}").status_code, 401)
                same(client.post("/api/v1/chats", json={"content": "restart nginx"}).status_code, 401)

        check("without a sign-in nothing is answered, on either address", guest)

        def pretend():
            same(api.get("/api/v1/runs", headers={"x-ops-role": "admin", "x-ops-user": "x"}).status_code, 401)
            same(api.post("/api/v1/internal/data", json={"op": "find", "collection": "operators"}).status_code, 401)
            same(web.post("/api/v1/internal/data", json={"op": "find", "collection": "operators"}, headers={"x-ops-token": TOKEN}).status_code, 404)

        check("a role in a header is not believed", pretend)

        def sign_in():
            same(web.post("/api/v1/login", json={"username": "admin", "password": "wrong-password"}).status_code, 401)
            res = web.post("/api/v1/login", json={"username": "admin", "password": "sprouts-admin"})
            same((res.status_code, res.json()["operator"]["role"], "token" in res.json()), (200, "admin", False))
            assert "HttpOnly" in res.headers["set-cookie"]
            same(web.get("/api/v1/me").json()["user"]["role"], "admin")

        check("sign-in gives an HttpOnly cookie, and the page is signed in", sign_in)
        jwt = web.cookies.get("ops-session") or ""

        def token():
            same(api.get("/api/v1/me", headers={"authorization": f"Bearer {jwt}"}).status_code, 200)
            head, body, sig = jwt.split(".")
            for bad in (f"{head}.{body}.{sig[:-2]}AA", f"{head}.{body}x.{sig}", f"{head}.{body}."):
                same(api.get("/api/v1/me", headers={"authorization": f"Bearer {bad}"}).status_code, 401)

        check("the backend takes the JWT itself, and refuses a changed one", token)

        def deploy():
            res = web.post("/api/v1/chats", json={"content": "deploy sproutsbackend-consumers to staging"}).json()
            run = res["run"]["run_id"]
            until(lambda: web.get(f"/api/v1/runs/{run}").json()["run"]["state"] in {"succeeded", "failed"}, 60)
            found = web.get(f"/api/v1/runs/{run}").json()["run"]
            same((found["state"], found["plan"]["steps"][0]["job"]), ("succeeded", f"{base.STACK}/SproutsBackend-Dev-Deploy"))
            assert web.get("/api/v1/chats").json()["chats"], "the chat is listed"

        check("a deploy asked in the console runs in Jenkins", deploy)

        def report():
            until(lambda: database.reports.find_one({"kind": "report"}))
            row = database.reports.find_one({"kind": "report"})
            assert "content_b64" not in row and row["storage"] == "idrive", row
            kept = files._client.get_object(Bucket=files.bucket(), Key=row["storage_key"])["Body"].read()
            got = web.get(f"/api/v1/reports/{row['id']}")
            same((got.status_code, got.content), (200, kept))
            same(httpx.get(f"{UI}/api/v1/reports/{row['id']}", trust_env=False).status_code, 401)
            same(httpx.get(f"{API}/api/v1/internal/files/{row['id']}", trust_env=False).status_code, 401)

        check("the run's report is a file in the bucket, and opens only after sign-in", report)

        def share():
            made = web.post("/api/v1/operators", json={"name": "Reader", "username": "reader", "email": "reader@example.com", "role": "member", "password": "reader-password"})
            same(made.status_code, 200)
            reader = httpx.Client(base_url=UI, timeout=90, trust_env=False)
            same(reader.post("/api/v1/login", json={"username": "reader", "password": "reader-password"}).status_code, 200)
            chat = web.get("/api/v1/chats").json()["chats"][0]["id"]
            for method in ("POST", "DELETE"):
                same(reader.request(method, f"/api/v1/chats/{chat}/share").status_code, 404)
            made = web.post(f"/api/v1/chats/{chat}/share").json()["share"]
            link = f"/api/v1/shared/{made['token']}"
            same(httpx.get(f"{UI}{link}", trust_env=False).status_code, 401)
            # The reader gets the chat by its link, and still not the chat or the run itself.
            seen = reader.get(link).json()
            same([item["role"] for item in seen["messages"]], ["user", "assistant"])
            run = seen["runs"][0]
            assert run["report"] and run["plan"]["steps"] and "hash" not in run["plan"] and "chat_id" not in seen, seen
            same(reader.get(f"/api/v1/chats/{chat}").status_code, 403)
            same(reader.get(f"/api/v1/runs/{run['run_id']}").status_code, 404)
            # A later message needs a new share. The address stays the same. A secret in it is not shown.
            database.messages.insert_one({"id": "msg-late", "chat_id": chat, "role": "user", "content": "use password=hunter2", "payload": {"file": {"name": "a.log", "text": "private"}}, "created_at": "2999-01-01"})
            same(len(reader.get(link).json()["messages"]), 2)
            same(web.post(f"/api/v1/chats/{chat}/share").json()["share"]["token"], made["token"])
            late = reader.get(link).json()["messages"]
            same((len(late), late[2]["payload"]["file_name"]), (3, "a.log"))
            assert "hunter2" not in str(late) and "private" not in str(late), late
            database.messages.delete_one({"id": "msg-late"})
            same(len(reader.get(link).json()["messages"]), 0)
            same(web.delete(f"/api/v1/chats/{chat}/share").status_code, 200)
            for gone in (link, "/api/v1/shared/null", "/api/v1/shared/undefined"):
                same(reader.get(gone).status_code, 404)
            assert web.post(f"/api/v1/chats/{chat}/share").json()["share"]["token"] != made["token"], "a stopped link stays stopped"

        check("a shared chat is read by its link after sign-in, and by nothing else", share)

        def pages():
            for path in ("runs", "chats", "projects", "prompts", "notifications", "operators", "integrations", "settings/llm", "settings/standards", "documents", "connectors", "health/services"):
                res = web.get(f"/api/v1/{path}")
                same((path, res.status_code), (path, 200))
            assert web.get("/api/v1/documents").json()["folders"][0]["files"], "the code documents are found"

        check("the data of every page comes from the backend", pages)

        def sdlc():
            order = {"query": "deploy sproutsbackend-consumers to staging", "request_id": "task-1"}
            same(api.post("/api/v1/deployments", json=order).status_code, 401)
            same(api.post("/api/v1/deployments", json=order, headers={"authorization": f"Bearer {jwt}"}).status_code, 401)
            res = api.post("/api/v1/deployments", json=order, headers={"authorization": f"Bearer {SDLC}"})
            same((res.status_code, res.json()["status"]), (200, "success"))
            assert res.json()["status_url"].startswith(f"{API}/api/v1/deployments/") and res.json()["console_url"].startswith(UI)
            same(api.get(res.json()["status_url"], headers={"authorization": f"Bearer {SDLC}"}).json()["status"], "success")

        check("the SDLC agent deploys on the backend address with its own token", sdlc)

        def edge():
            for client in (api, web):
                same(httpx.post(f"{client.base_url}/api/v1/edge/poll".replace("//api", "/api"), json={"host": "vm"}, headers={"authorization": f"Bearer {EDGE}"}).status_code, 200)
            same(api.post("/api/v1/edge/poll", json={"host": "vm"}, headers={"authorization": "Bearer no"}).status_code, 401)

        check("a sub-agent reports to either address", edge)

        def inside():
            from app.decide.snapshot import _read_console
            from app.graphs.tools import ConsoleExecutor

            assert isinstance(_read_console(), dict), "the snapshot is read"
            refused = ConsoleExecutor()({"tool": "jenkins.build", "tier": "T1", "job": "x"}, {})
            assert not refused["ok"] and refused["error"]["class"] == "refused", refused

        check("the agent loop reaches the engine, and a change without a grant is refused", inside)

        def mutes():
            path = "/api/v1/notifications/mutes"
            same([web.get(path).json()[name]["muted"] for name in ("email", "app")], [False, False])
            same([web.post(path, json=body).status_code for body in ({"channel": "email"}, {"channel": "sms", "muted": True})], [400, 400])
            reader = httpx.Client(base_url=UI, timeout=90, trust_env=False)
            same(reader.post("/api/v1/login", json={"username": "reader", "password": "reader-password"}).status_code, 200)
            same(reader.post(path, json={"channel": "email", "muted": True}).status_code, 403)
            same(web.post(path, json={"channel": "email", "muted": True}).json()["email"]["muted"], True)
            same(web.post(path, json={"channel": "app", "muted": True}).json()["app"]["muted"], True)
            same([reader.get(path).json()[name]["muted"] for name in ("email", "app")], [True, False])
            # An alert while muted: listed, and the bell stays quiet for the one who muted it only.
            alert = {"kind": "alerts", "alerts": [{"status": "firing", "labels": {"alertname": "DiskFull", "instance": "vm-z"}}]}
            same(httpx.post("http://127.0.0.1:8852/api/v1/internal/agent-event", json=alert, headers={"x-ops-token": TOKEN}, trust_env=False).status_code, 200)
            mine, other = web.get("/api/v1/notifications").json(), reader.get("/api/v1/notifications").json()
            assert any("Disk full" in note["title"] for note in mine["notifications"]), mine
            same((mine["unread"], other["unread"] > 0), (0, True))

        check("muting email is for admins and for everyone, muting in app is personal", mutes)

        def restart():
            pid = int(subprocess.check_output(["pgrep", "-f", "engine/dist/server.mjs"], text=True).split()[0])
            os.kill(pid, signal.SIGKILL)
            until(lambda: not up(api, "/ready"), 5)
            same(web.get("/api/v1/me").status_code, 503)
            until(lambda: up(api, "/ready"), 20)
            same(web.get("/api/v1/me").status_code, 200)

        check("an engine that dies is started again, and people stay signed in", restart)

        def unmute():
            path = "/api/v1/notifications/mutes"
            same([web.get(path).json()[name]["muted"] for name in ("email", "app")], [True, True])
            for name in ("email", "app"):
                same(web.post(path, json={"channel": name, "muted": False}).json()[name]["muted"], False)
            assert not any("Disk full" in note["title"] and not note["read"] for note in web.get("/api/v1/notifications").json()["notifications"])

        check("a restart keeps the mutes, and unmuting does not ring for what came meanwhile", unmute)

        def sign_out():
            same(web.post("/api/v1/logout").status_code, 200)
            same(web.get("/api/v1/me").status_code, 401)
            same(api.get("/api/v1/me", headers={"authorization": f"Bearer {jwt}"}).status_code, 401)

        check("after sign-out the old JWT is refused", sign_out)
    finally:
        ui.terminate()
        server.should_exit = True
        thread.join(timeout=15)
        jenkins.terminate()
    check("the engine ends with the API", lambda: until(lambda: subprocess.run(["pgrep", "-f", "engine/dist/server.mjs"], capture_output=True).returncode == 1, 8))
    print("all passed" if not failures else f"{failures} failed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
