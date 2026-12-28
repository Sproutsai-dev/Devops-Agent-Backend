"""One checkpointer for every graph: MongoDB when the API is connected to Mongo, memory otherwise (tests, REQUIRE_MONGO=off)."""

from __future__ import annotations

import threading
from typing import Any

_lock = threading.Lock()
_saver: Any = None


def checkpointer() -> Any:
    global _saver
    with _lock:
        if _saver is not None:
            return _saver
        from app.store.mongo_client import _client, database

        db = database()
        if db is not None and _client is not None:
            from langgraph.checkpoint.mongodb import MongoDBSaver

            # An error here is passed on, and the next call tries again. Memory would lose every waiting approval at a restart.
            _saver = MongoDBSaver(_client, db_name=db.name, checkpoint_collection_name="graph_checkpoints", writes_collection_name="graph_writes")
            return _saver
        from langgraph.checkpoint.memory import InMemorySaver

        _saver = InMemorySaver()
        return _saver


def reset_checkpointer() -> None:
    global _saver
    with _lock:
        _saver = None
