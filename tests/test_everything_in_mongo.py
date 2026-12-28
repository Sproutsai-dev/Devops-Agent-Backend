"""Everything is stored in MongoDB: a write that did not land is reported, nothing falls back to memory, old files are copied once."""

import importlib.util
import json
from pathlib import Path

import mongomock
import pytest
from fastapi.testclient import TestClient

from app.agentic.triggers import record_alert
from app.decide.store import MongoDocStore
from app.graphs import checkpoint
from app.main import app
from app.store import mongo_client

client = TestClient(app)
ADMIN = {"x-ops-role": "admin", "x-ops-user": "console"}

_spec = importlib.util.spec_from_file_location("import_local_data", Path(__file__).resolve().parents[1] / "scripts" / "import_local_data.py")
importer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(importer)


@pytest.mark.parametrize("method,path", [("put", "notifications/N-1"), ("delete", "chats/c-1"), ("get", "notifications"), ("get", "integrations/default")])
def test_a_store_call_without_the_database_is_an_error_and_not_ok(monkeypatch, method, path):
    monkeypatch.setattr(mongo_client, "_client", None)
    body = {"json": {"doc": {"id": "N-1"}}} if method == "put" else {}
    assert getattr(client, method)(f"/api/v1/store/{path}", headers=ADMIN, **body).status_code == 503


def test_a_failing_checkpointer_does_not_fall_back_to_memory(monkeypatch):
    import langgraph.checkpoint.mongodb as saver

    def broken(*_args, **_kw):
        raise ConnectionError("index not created")

    checkpoint.reset_checkpointer()
    monkeypatch.setattr(mongo_client, "_client", mongomock.MongoClient())
    monkeypatch.setattr(saver, "MongoDBSaver", broken)
    with pytest.raises(ConnectionError):
        checkpoint.checkpointer()
    monkeypatch.setattr(saver, "MongoDBSaver", lambda *_args, **_kw: "mongo saver")
    assert checkpoint.checkpointer() == "mongo saver"
    checkpoint.reset_checkpointer()


def test_an_alert_is_stored_in_mongo():
    db = mongomock.MongoClient()["ops_test"]
    record_alert('{"alerts": []}', MongoDocStore(db, create_indexes=False))
    assert db.alerts.find_one()["payload"] == '{"alerts": []}'


def _run(run_id, prompt, owner):
    return {"run": {"run_id": run_id, "prompt": prompt, "requested_by": owner, "workflow": "ssh", "state": "failed"}}


@pytest.fixture
def local(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "azure-cost-review-a.pdf").write_bytes(b"%PDF-1.4\xff\x00")
    old = tmp_path / "old.json"
    old.write_text(json.dumps({
        "operators": [{"id": "op-old", "email": "admin@example.com"}],
        "projects": [{"id": "prj-old", "name": "Backend", "owner_id": "op-old", "created_at": "2026-12-16"}],
        "chats": [{"id": "chat-1", "project_id": "prj-old", "owner_id": "op-old", "title": "t", "run_id": "R-0001", "created_at": "2026-12-16"}],
        "messages": [{"id": "msg-1", "chat_id": "chat-1", "role": "assistant", "content": "R-0001 is done", "payload": {"run_id": "R-0001"}, "created_at": "2026-12-16"}],
        "runs": [{"run_id": "R-0001", "payload": _run("R-0001", "old", "op-old"), "updated_at": "2026-12-16"}, {"run_id": "R-0002", "payload": _run("R-0002", "two", "op-old"), "updated_at": "2026-12-16"}],
        "emails": [],
    }))
    return ["--reports", str(reports), "--old-data", str(old)]


def test_the_import_adds_once_and_never_changes_what_is_stored(local):
    db = mongomock.MongoClient()["ops_test"]
    newer = {"id": "R-0001", "run_id": "R-0001", "payload": _run("R-0001", "newer", "op-new")}
    db.runs.insert_one(dict(newer))
    db.operators.insert_one({"id": "op-new", "email": "admin@example.com"})
    db.projects.insert_one({"id": "prj-new", "name": "Backend"})

    assert importer.main(db, local) == 0
    assert db.chats.count_documents({}) == 0 and db.reports.count_documents({}) == 0

    for _ in range(2):
        assert importer.main(db, [*local, "--apply"]) == 0
        assert {name: db[name].count_documents({}) for name in ("runs", "chats", "messages", "reports", "projects")} == {"runs": 3, "chats": 1, "messages": 1, "reports": 1, "projects": 1}
    assert db.runs.find_one({"run_id": "R-0001"}, {"_id": 0}) == newer
    chat = db.chats.find_one({"id": "chat-1"})
    assert (chat["run_id"], chat["owner_id"], chat["project_id"]) == ("R-0001-old", "op-new", "prj-new")
    message = db.messages.find_one({"id": "msg-1"})
    assert message["payload"]["run_id"] == "R-0001-old" and message["content"] == "R-0001 is done"
    assert not importer.broken_links(db)


def test_a_chat_whose_report_is_not_stored_is_named():
    db = mongomock.MongoClient()["ops_test"]
    db.messages.insert_one({"id": "m", "chat_id": "chat-1", "role": "assistant", "content": "PDF report: /api/v1/reports/gone.pdf"})
    assert importer.broken_links(db) == ["chat chat-1: report gone.pdf is not in MongoDB"]
