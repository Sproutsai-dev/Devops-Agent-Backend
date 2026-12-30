"""Report files go to the iDrive bucket. MongoDB keeps their details, never their content."""

import base64
import hashlib

import mongomock
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

import app.store.files as files
import app.store.mongo_client as mongo
from app.main import app
from app.secrets.vault import vault

client = TestClient(app)
ADMIN = {"x-ops-role": "admin", "x-ops-user": "console"}
PDF = b"%PDF-1.4 cost"


def data(op, **body):
    return client.post("/api/v1/internal/data", json={"op": op, "collection": "reports", **body}, headers=ADMIN)


def doc(content=PDF, **more):
    return {"id": "cost.pdf", "kind": "pdf", "content_type": "application/pdf", "run_id": "R-0001", "content_b64": base64.b64encode(content).decode(), **more}


@pytest.fixture
def db(monkeypatch):
    client_ = mongomock.MongoClient()
    monkeypatch.setattr(mongo, "_client", client_)
    monkeypatch.setitem(mongo._status, "database", "ops_test")
    monkeypatch.setattr(files, "_client", None)
    return client_["ops_test"]


@pytest.fixture
def keys(monkeypatch):
    monkeypatch.setattr(vault, "read_vault", lambda name: ({"IDRIVE_E2_ACCESS_KEY": "AK", "IDRIVE_E2_SECRET_KEY": "SK"}.get(name), name))


@pytest.fixture
def s3(db, keys, monkeypatch):
    with mock_aws():
        import boto3

        made = boto3.client("s3", region_name="us-west-2", aws_access_key_id="AK", aws_secret_access_key="SK")
        made.create_bucket(Bucket="devops-agent", CreateBucketConfiguration={"LocationConstraint": "us-west-2"})
        monkeypatch.setattr(files, "_client", made)
        yield made


def objects(s3):
    return [o["Key"] for o in s3.list_objects_v2(Bucket="devops-agent").get("Contents", [])]


def test_a_saved_pdf_is_in_the_bucket_and_not_in_mongo(db, s3):
    assert data("insert", doc=doc()).status_code == 200
    row = db.reports.find_one({"id": "cost.pdf"})
    assert "content_b64" not in row
    assert row["storage"] == "idrive" and row["size"] == len(PDF) and row["sha256"] == hashlib.sha256(PDF).hexdigest()
    assert row["links"] == ["runs:R-0001"]
    assert objects(s3) == [row["storage_key"]]
    got = client.get("/api/v1/internal/files/cost.pdf", headers=ADMIN)
    assert got.content == PDF and got.headers["content-type"] == "application/pdf" and "no-store" in got.headers["cache-control"]


def test_the_object_has_no_public_grant(db, s3):
    data("insert", doc=doc())
    grants = s3.get_object_acl(Bucket="devops-agent", Key=objects(s3)[0])["Grants"]
    assert all("URI" not in g["Grantee"] for g in grants)


def test_a_new_version_replaces_the_same_object(db, s3):
    assert data("patch", filter={"id": "cost.pdf"}, fields=doc()).json() == {"matched": 0}
    assert objects(s3) == []
    data("insert", doc=doc())
    assert data("patch", filter={"id": "cost.pdf"}, fields=doc(b"%PDF-new")).json() == {"matched": 1}
    assert len(objects(s3)) == 1
    assert client.get("/api/v1/internal/files/cost.pdf", headers=ADMIN).content == b"%PDF-new"


def test_a_file_saved_before_idrive_still_opens_and_is_not_touched(db, s3):
    db.reports.insert_one(doc())
    assert client.get("/api/v1/internal/files/cost.pdf", headers=ADMIN).content == PDF
    assert db.reports.find_one({"id": "cost.pdf"})["content_b64"] and objects(s3) == []


def test_removing_the_row_removes_the_file(db, s3):
    data("insert", doc=doc())
    assert data("remove", filter={"id": "cost.pdf"}).json() == {"deleted": 1}
    assert objects(s3) == [] and db.reports.count_documents({}) == 0


def test_without_keys_nothing_is_saved_and_the_reason_is_told(db, monkeypatch):
    monkeypatch.setattr(vault, "read_vault", lambda name: (None, None))
    res = data("insert", doc=doc())
    assert res.status_code == 422 and "IDRIVE-E2-ACCESS-KEY is not in Key Vault" in res.json()["detail"]
    assert db.reports.count_documents({}) == 0


def test_a_refused_upload_is_an_error_without_the_key(db, s3, caplog):
    s3.delete_bucket(Bucket="devops-agent")
    res = data("insert", doc=doc())
    assert res.status_code == 503 and "NoSuchBucket" in res.json()["detail"]
    assert db.reports.count_documents({}) == 0 and "SK" not in caplog.text


@pytest.mark.parametrize("bad", [{"id": "../x.pdf"}, {"content_b64": "not base64!"}, {"content_b64": ""}])
def test_bad_files_are_refused(db, s3, bad):
    assert data("insert", doc={**doc(), **bad}).status_code == 400
    assert objects(s3) == []


def test_only_the_console_server_reads_files(db, s3):
    data("insert", doc=doc())
    assert client.get("/api/v1/internal/files/cost.pdf", headers={"x-ops-role": "member"}).status_code == 403
    assert client.get("/api/v1/internal/files/none.pdf", headers=ADMIN).status_code == 404


def test_the_address_and_the_client_settings(db, keys, monkeypatch):
    s3 = files._s3()
    assert s3.meta.endpoint_url == "https://s3.us-west-2.idrivee2.com"
    assert s3.meta.config.s3["addressing_style"] == "path"
    monkeypatch.setenv("IDRIVE_ENDPOINT", "http://plain.example")
    with pytest.raises(files.FilesNotSetUp):
        files.endpoint()


def test_the_address_in_key_vault_is_used_with_its_region(db, monkeypatch):
    stored = {"IDRIVE_E2_ACCESS_KEY": "AK", "IDRIVE_E2_SECRET_KEY": "SK", "IDRIVE_E2_ENDPOINT": "s3.us-east-1.idrivee2.com"}
    monkeypatch.setattr(vault, "read_vault", lambda name: (stored.get(name), name))
    s3 = files._s3()
    assert (s3.meta.endpoint_url, s3.meta.region_name) == ("https://s3.us-east-1.idrivee2.com", "us-east-1")


def test_old_files_are_copied_and_stay_in_mongo(db, s3):
    from scripts.copy_reports_to_idrive import copy_reports

    lines = []
    db.reports.insert_many([doc(created_at="2026-12-19T10:00:00+00:00"), {**doc(), "id": "bad name.pdf"}, {"id": "text-only", "body": "x"}])
    data("insert", doc={**doc(), "id": "new.pdf"})
    before = db.reports.find_one({"id": "cost.pdf"})
    assert copy_reports(db, False, lines.append) == (2, 0)
    assert len(objects(s3)) == 1 and db.reports.find_one({"id": "cost.pdf"}) == before
    assert copy_reports(db, True, lines.append) == (1, 1)
    after = db.reports.find_one({"id": "cost.pdf"})
    assert after["storage_key"] == "reports/2026-12/cost.pdf" and {k: after[k] for k in before} == before
    assert s3.get_object(Bucket="devops-agent", Key=after["storage_key"])["Body"].read() == PDF
    assert copy_reports(db, True, lines.append) == (0, 1)
    assert "FAIL     bad name.pdf" in lines[-1]
