"""Running all the time: what a restart leaves behind, and starting without the database."""

import pytest

from app import main
from app.decide.remediation import REMEDIATIONS, Remediations, close_interrupted_later, set_remediations
from app.decide.store import MemoryDocStore
from app.store import mongo_client


@pytest.fixture
def loops():
    store = MemoryDocStore()
    for rid, status in {"FX-1": "running", "FX-2": "awaiting_approval", "FX-3": "fixed", "FX-4": "running", "WA-1": "watching"}.items():
        store.put(REMEDIATIONS, rid, {"id": rid, "status": status, "mode": "fix"})
    return Remediations(store=store, executor=lambda step, ctx: {"ok": True}, model=None)


def test_a_loop_whose_process_is_gone_is_closed_and_others_are_left_alone(loops):
    told = []
    loops.on_finish = lambda doc: told.append(doc["id"])
    before = loops.working()
    assert set(before) == {"FX-1", "FX-4", "WA-1"}
    # FX-4 moved after the start: another process still works on it.
    loops.store.put(REMEDIATIONS, "FX-4", {"id": "FX-4", "status": "running", "mode": "fix", "round": 2})
    before["FX-4"] = "2026-01-01T00:00:00Z"
    assert sorted(loops.close_interrupted(before)) == ["FX-1", "WA-1"]
    assert loops.get("FX-1")["interrupted"] is True
    assert "restarted" in loops.get("FX-1")["stop_reason"] and loops.get("FX-1")["status"] == "stopped"
    assert loops.get("FX-2")["status"] == "awaiting_approval" and loops.get("FX-4")["status"] == "running"
    assert sorted(told) == ["FX-1", "WA-1"]


def test_the_check_runs_after_the_wait(loops):
    set_remediations(loops)
    try:
        close_interrupted_later(wait=0).join(5)
        assert loops.get("FX-1")["status"] == "stopped" and loops.get("FX-2")["status"] == "awaiting_approval"
    finally:
        set_remediations(None)


def test_the_api_does_not_start_without_a_required_database(monkeypatch):
    monkeypatch.setattr(mongo_client, "_status", {"connected": False, "detail": "MONGO_URI did not connect."})
    monkeypatch.setenv("REQUIRE_MONGO", "off")
    main.require_database()
    monkeypatch.delenv("REQUIRE_MONGO")
    with pytest.raises(RuntimeError, match="did not connect"):
        main.require_database()
    monkeypatch.setattr(mongo_client, "_status", {"connected": True, "detail": ""})
    main.require_database()
