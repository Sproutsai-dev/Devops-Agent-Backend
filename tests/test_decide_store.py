"""The Mongo store keeps the same contract as the memory store (checked with mongomock)."""

import mongomock
import pytest

from app.decide.store import MemoryDocStore, MongoDocStore, VersionConflict


@pytest.fixture(params=["memory", "mongo"])
def store(request):
    if request.param == "memory":
        return MemoryDocStore()
    return MongoDocStore(mongomock.MongoClient()["ops_test"])


def test_put_get_version(store):
    first = store.put("decisions", "D-1", {"status": "planned", "choice": {"choice_id": "D-1-c1"}})
    assert first["version"] == 1
    second = store.put("decisions", "D-1", {"status": "running"}, expected_version=1)
    assert second["version"] == 2
    with pytest.raises(VersionConflict):
        store.put("decisions", "D-1", {"status": "x"}, expected_version=1)


def test_find_and_claim_with_nested_keys(store):
    store.put("decisions", "D-2", {"chat_id": "c", "status": "awaiting_choice", "choice": {"choice_id": "D-2-c1"}})
    assert store.find("decisions", {"chat_id": "c", "choice.choice_id": "D-2-c1"})
    assert store.claim("decisions", "D-2", {"status": "awaiting_choice", "choice.choice_id": "D-2-c1"}, {"status": "resuming"})
    assert not store.claim("decisions", "D-2", {"status": "awaiting_choice"}, {"status": "again"})


def test_next_id(store):
    assert store.next_id("D") != store.next_id("D")
