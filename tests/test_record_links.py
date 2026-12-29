"""Every stored record names the records it belongs to, and one id leads to all of them."""

import copy
import importlib.util
from pathlib import Path

import mongomock
import pytest
from fastapi.testclient import TestClient

from app.agentic.triggers import link_alert, record_alert
from app.decide.store import MongoDocStore
from app.main import app
from app.store import mongo_client
from app.store.links import RULES, link_existing, links_of, related

client = TestClient(app)
ADMIN = {"x-ops-role": "admin", "x-ops-user": "console"}
TOKEN = "s3cr3t-token-of-an-approval"

_spec = importlib.util.spec_from_file_location("link_records", Path(__file__).resolve().parents[1] / "scripts" / "link_records.py")
script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(script)


@pytest.fixture
def db(monkeypatch):
    mongo = mongomock.MongoClient()
    monkeypatch.setattr(mongo_client, "_client", mongo)
    monkeypatch.setitem(mongo_client._status, "database", "ops_test")
    return mongo["ops_test"]


def save_everything(db):
    """One deploy from question to mail, and another person's chat in the same project, saved the way the app saves them."""
    insert, upsert, patch = mongo_client.insert_doc, mongo_client.upsert, mongo_client.patch_docs
    st = MongoDocStore(db, create_indexes=False)
    insert("operators", {"id": "op-1", "email": "a@x.dev", "password_hash": "HASH"})
    insert("sessions", {"id": "jti-1", "token": "jti-1", "operator_id": "op-1"})
    insert("projects", {"id": "prj-1", "name": "P", "owner_id": "op-1"})
    for chat, run in (("chat-1", "R-0001"), ("chat-2", "R-0002")):
        insert("chats", {"id": chat, "project_id": "prj-1", "owner_id": "op-1", "run_id": None, "share_token": "SHARE"})
        insert("messages", {"id": f"msg-q-{chat}", "chat_id": chat, "role": "user", "content": "deploy", "payload": {}})
        upsert("questions", f"msg-q-{chat}", {"chat_id": chat, "content": "deploy"})
        insert("messages", {"id": f"msg-a-{chat}", "chat_id": chat, "role": "assistant", "content": "ok", "payload": {"run_id": run, "question_id": f"msg-q-{chat}"}})
        insert("runs", {"id": run, "run_id": run, "payload": {"run": {"run_id": run, "chat_id": chat, "requested_by": "op-1", "decision_id": f"D-{run}"}, "events": []}})
        patch("chats", {"id": chat}, {"run_id": run})
        st.put("decisions", f"D-{run}", {"chat_id": chat, "requested_by": "op-1", "status": "planned"})
        st.claim("decisions", f"D-{run}", {"status": "planned"}, {"status": "running", "run_id": run})
        st.put("run_gates", run, {"run_id": run, "decision_id": f"D-{run}", "chat_id": chat})
        st.put("turn_outcomes", f"D-{run}", {"chat_id": chat, "user": "op-1"})
        st.put("chat_context", chat, {"owner": "op-1"}, expected_version=0)
    st.put("remediations", "WA-0001", {"chat_id": "chat-1", "decision_id": "D-R-0001", "watch": {"run_id": "R-0001"}})
    st.put("agent_grants", "G-bearer", {"loop_id": "WA-0001", "approved_by": "op-1"})
    insert("deployments", {"id": "dep-1", "chat_id": "", "run_id": ""})
    patch("deployments", {"id": "dep-1"}, {"id": "dep-1", "chat_id": "chat-1", "run_id": "R-0001"})
    upsert("approvals", "R-0001", {"status": "pending"})
    insert("approval_tokens", {"id": TOKEN, "token": TOKEN, "run_id": "R-0001"})
    upsert("notifications", "N-0001", {"title": "t", "run_id": "R-0001"})
    insert("emails", {"id": "mail-1", "related_run_id": "R-0001", "notification_ids": [], "body": f"Approve: https://x.dev/approvals/{TOKEN}"})
    st.put("mail_outbox", "M-0001", {"kind": "approval", "ref": "R-0001"})
    insert("reports", {"id": "cost.pdf", "run_id": "R-0001", "content_b64": "UERG"})
    db.graph_checkpoints.insert_one({"thread_id": "D-R-0001"})


FIRST = {
    "chats:chat-1", "messages:msg-q-chat-1", "messages:msg-a-chat-1", "questions:msg-q-chat-1", "runs:R-0001", "decisions:D-R-0001", "run_gates:R-0001",
    "turn_outcomes:D-R-0001", "chat_context:chat-1", "remediations:WA-0001", "deployments:dep-1", "approvals:R-0001", "notifications:N-0001", "emails:mail-1",
    "mail_outbox:M-0001", "reports:cost.pdf",
}
SHARED = {"operators:op-1", "projects:prj-1"}
HIDDEN = {"approval_tokens:(hidden)", "agent_grants:(hidden)"}


def refs(answer):
    return {f"{name}:{row['id']}" for name, rows in answer["related"].items() for row in rows} | {f"{name}:{row['id']}" for name, row in answer["records"].items()}


@pytest.mark.parametrize("start", sorted(FIRST))
def test_any_record_of_a_deploy_leads_to_all_the_others_and_not_to_another_chat(db, start):
    save_everything(db)
    answer = related(db, start.split(":", 1)[1])
    assert refs(answer) == FIRST | SHARED | HIDDEN
    assert answer["missing"] == [] and not answer["truncated"]
    assert answer["counts"]["graph_checkpoints"] == 1


def test_a_project_leads_to_every_chat_in_it(db):
    save_everything(db)
    found = refs(related(db, "prj-1"))
    assert FIRST <= found and {"chats:chat-2", "runs:R-0002", "messages:msg-a-chat-2"} <= found


def test_no_key_or_secret_is_shown_or_accepted_as_an_id(db):
    save_everything(db)
    for start in ("R-0001", "op-1"):
        shown = str(related(db, start))
        assert not [secret for secret in (TOKEN, "HASH", "jti-1", "G-bearer", "UERG", "SHARE") if secret in shown]
    for key in (TOKEN, "jti-1", "G-bearer"):
        assert related(db, key) is None


def test_a_chat_keeps_the_link_to_each_of_its_runs(db):
    save_everything(db)
    mongo_client.patch_docs("chats", {"id": "chat-1"}, {"run_id": "R-0009", "links": []})
    assert {"runs:R-0001", "runs:R-0009", "projects:prj-1"} <= set(db.chats.find_one({"id": "chat-1"})["links"])
    assert related(db, "chat-1")["missing"] == ["runs:R-0009"]


def test_a_read_and_saved_record_keeps_its_links_and_version(db):
    st = MongoDocStore(db, create_indexes=False)
    st.put("chat_context", "chat-1", {"owner": "op-1"}, expected_version=0)
    doc = st.get("chat_context", "chat-1")
    again = st.put("chat_context", "chat-1", doc, expected_version=1)
    assert again["version"] == 2 and set(again["links"]) == {"chats:chat-1", "operators:op-1"}


def test_stored_records_get_their_links_and_nothing_else_changes(db, capsys):
    save_everything(db)
    db.messages.insert_one({"id": "msg-old", "chat_id": "chat-1", "content": "PDF report: /api/v1/reports/cost.pdf", "updated_at": "then"})
    linked = {name: list(db[name].find()) for name in RULES}
    for name in RULES:
        db[name].update_many({}, {"$unset": {"links": ""}})
    bare = {name: list(db[name].find()) for name in RULES}

    assert script.main(db, []) == 0 and "Nothing was written" in capsys.readouterr().out
    assert {name: list(db[name].find()) for name in RULES} == bare
    assert script.main(db, ["--apply"]) == 0 and "Every record has its links" in capsys.readouterr().out
    for name in RULES:
        for before, after in zip(bare[name], db[name].find()):
            after = copy.deepcopy(after)
            links = after.pop("links", [])
            assert after == before
            assert set(links) >= set(next(r for r in linked[name] if r["_id"] == after["_id"]).get("links") or [])
    assert set(db.messages.find_one({"id": "msg-old"})["links"]) == {"chats:chat-1", "reports:cost.pdf"}
    assert sum(row["to_link"] for row in link_existing(db, apply=True).values()) == 0


def test_an_alert_names_the_investigation_it_opened(db):
    st = MongoDocStore(db, create_indexes=False)
    st.put("remediations", "INV-0001", {"chat_id": ""})
    link_alert(record_alert("{}", st), [{"action": "opened", "remediation_id": "INV-0001"}, {"action": "failed"}], st)
    assert "alerts" in related(db, "INV-0001")["related"]


@pytest.mark.parametrize("collection,doc,expected", [
    ("emails", {"related_run_id": "req-9"}, ["operator_requests:req-9"]),
    ("emails", {"related_run_id": "health-web", "notification_ids": ["N-1", "N-2"]}, ["notifications:N-1", "notifications:N-2"]),
    ("decisions", {"client_turn_id": "chat-1:1700"}, []),
    ("decisions", {"client_turn_id": "dep-1"}, ["deployments:dep-1"]),
    ("runs", {"payload": '{"run": {"chat_id": "chat-1"}}'}, ["chats:chat-1"]),
    ("runs", {"payload": None}, []),
    ("settings", {"id": "ops"}, []),
])
def test_links_of(collection, doc, expected):
    assert links_of(collection, doc) == expected


def test_a_large_answer_says_that_it_is_cut(db):
    save_everything(db)
    answer = related(db, "R-0001", limit=5)
    assert answer["truncated"] and len(refs(answer)) <= 5


def test_the_route_is_for_admins_and_says_when_nothing_is_there(db, monkeypatch):
    save_everything(db)
    path = "/api/v1/records/R-0001"
    assert client.get(path, headers={"x-ops-role": "member", "x-ops-user": "op-1"}).status_code == 403
    assert client.get("/api/v1/records/nothing", headers=ADMIN).status_code == 404
    body = client.get(path, params={"brief": "true"}, headers=ADMIN).json()
    assert refs(body) == FIRST | SHARED | HIDDEN and "payload" not in body["records"]["runs"]
    monkeypatch.setattr(mongo_client, "_client", None)
    assert client.get(path, headers=ADMIN).status_code == 503
