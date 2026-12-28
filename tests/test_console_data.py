from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
ADMIN = {"x-ops-role": "admin", "x-ops-user": "console"}


def test_given_member_when_data_query_then_403():
    res = client.post("/api/v1/internal/data", json={"op": "find", "collection": "operators"}, headers={"x-ops-role": "member"})
    assert res.status_code == 403


def test_given_operator_when_filter_uses_query_operator_then_400():
    res = client.post(
        "/api/v1/internal/data",
        json={"op": "find", "collection": "operators", "filter": {"$where": "1"}},
        headers=ADMIN,
    )
    assert res.status_code == 400


def test_given_remove_without_filter_when_data_query_then_400():
    res = client.post(
        "/api/v1/internal/data",
        json={"op": "remove", "collection": "operators", "filter": {}},
        headers=ADMIN,
    )
    assert res.status_code == 400


def test_given_find_when_database_returns_rows_then_docs(monkeypatch):
    monkeypatch.setattr("app.main.find_docs", lambda collection, filt, sort, limit: [{"id": "op-1", "username": "admin"}])
    res = client.post(
        "/api/v1/internal/data",
        json={"op": "find", "collection": "operators", "filter": {"username": "admin"}},
        headers=ADMIN,
    )
    assert res.status_code == 200
    assert res.json()["docs"][0]["id"] == "op-1"


def test_given_unknown_collection_when_data_query_then_404():
    res = client.post("/api/v1/internal/data", json={"op": "count", "collection": "secrets"}, headers=ADMIN)
    assert res.status_code == 404


def test_given_reports_collection_when_pdf_is_stored_then_the_same_row_is_read(monkeypatch):
    saved = {}

    def insert_doc(collection, doc):
        saved["collection"] = collection
        saved["doc"] = doc

    monkeypatch.setattr("app.main.insert_doc", insert_doc)
    monkeypatch.setattr(
        "app.main.find_docs",
        lambda collection, filt, sort, limit: [saved["doc"]] if collection == "reports" else [],
    )
    written = client.post(
        "/api/v1/internal/data",
        json={
            "op": "insert",
            "collection": "reports",
            "doc": {"id": "azure-cost-review.pdf", "content_b64": "JVBERi0=", "content_type": "application/pdf"},
        },
        headers=ADMIN,
    )
    assert written.status_code == 200
    assert saved["collection"] == "reports"
    read = client.post(
        "/api/v1/internal/data",
        json={"op": "find", "collection": "reports", "filter": {"id": "azure-cost-review.pdf"}},
        headers=ADMIN,
    )
    assert read.status_code == 200
    assert read.json()["docs"][0]["content_b64"] == "JVBERi0="


def test_given_reports_filter_with_query_operator_when_find_then_400():
    res = client.post(
        "/api/v1/internal/data",
        json={"op": "find", "collection": "reports", "filter": {"$where": "1"}},
        headers=ADMIN,
    )
    assert res.status_code == 400
