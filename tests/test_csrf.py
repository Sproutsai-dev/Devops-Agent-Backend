from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_same_origin_write_allowed():
    res = client.post(
        "/api/v1/conversations",
        json={"content": "Show errors for sproutsbackend in the last 30 minutes"},
        headers={"sec-fetch-site": "same-origin", "x-ops-role": "member", "x-ops-user": "u_member"},
    )
    assert res.status_code == 200


def test_cross_site_write_refused():
    res = client.post(
        "/api/v1/conversations",
        json={"content": "hello"},
        headers={"sec-fetch-site": "cross-site"},
    )
    assert res.status_code == 403


def test_missing_sec_fetch_site_allowed():
    res = client.post(
        "/api/v1/conversations",
        json={"content": "Show errors for sproutsbackend in the last 30 minutes"},
        headers={"x-ops-role": "member", "x-ops-user": "u_member"},
    )
    assert res.status_code == 200
