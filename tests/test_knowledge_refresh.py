"""Knowledge refresh: unchanged Jenkins jobs are not read again, removed sources go stale and are never retrieved,
and retrieval understands DevOps synonyms. In-memory store and fake providers only."""

from __future__ import annotations

from types import SimpleNamespace

from app.decide import knowledge
from app.decide.knowledge import expand_query, mark_unseen_stale, refresh, refresh_job_configs, retrieve, save_chunks
from app.decide.providers import Listing
from app.decide.store import MemoryDocStore, ensure_indexes
from app.registry.schema import load_registry

XML = "<flow-definition><description>{job} pipeline</description><definition><script>stage('Deploy') {{ sh 'helm upgrade {job}' }}</script></definition></flow-definition>"


class CountingReader:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, job: str) -> str:
        self.calls.append(job)
        return XML.format(job=job)


def _providers(jobs: list[str]):
    empty = lambda: Listing(items=[], error="")  # noqa: E731
    return SimpleNamespace(jobs=lambda: Listing(items=list(jobs), error=""), grafana=empty, groups=empty, services=empty, fleet=empty)


def _registry():
    reg = load_registry()
    return SimpleNamespace(services={}, release_naming=reg.release_naming)


def _live(store, source):
    return [d for d in store.find(knowledge.DOCS, {"source": source}) if d.get("text") and not d.get("stale")]


def test_unchanged_job_is_not_fetched_again():
    store = MemoryDocStore()
    reader = CountingReader()
    stats = refresh_job_configs(["a-deploy", "b-deploy"], store, reader, marker=lambda job: "build-7")
    assert sorted(reader.calls) == ["a-deploy", "b-deploy"] and stats["read"] == 2
    reader.calls.clear()
    stats = refresh_job_configs(["a-deploy", "b-deploy"], store, reader, marker=lambda job: "build-7")
    assert reader.calls == [] and stats["skipped"] == 2
    # A new build on one job reads only that job.
    stats = refresh_job_configs(["a-deploy", "b-deploy"], store, reader, marker=lambda job: "build-8" if job == "a-deploy" else "build-7")
    assert reader.calls == ["a-deploy"] and stats["unchanged"] == 1


def test_refresh_twice_reads_each_job_once():
    store = MemoryDocStore()
    reader = CountingReader()
    refresh(_providers(["x-deploy", "y-release"]), _registry(), store, read_jenkins=reader)
    assert sorted(reader.calls) == ["x-deploy", "y-release"]
    reader.calls.clear()
    counts = refresh(_providers(["x-deploy", "y-release"]), _registry(), store, read_jenkins=reader)
    assert reader.calls == [] and counts["jenkins_pipeline_stats"]["skipped"] == 2


def test_removed_job_is_marked_stale_and_not_retrieved():
    store = MemoryDocStore()
    reader = CountingReader()
    refresh(_providers(["keep-deploy", "zorblax-deploy"]), _registry(), store, read_jenkins=reader)
    knowledge._INDEX.clear()
    assert any("zorblax" in h["text"] for h in retrieve("zorblax deploy pipeline", store=store))

    counts = refresh(_providers(["keep-deploy"]), _registry(), store, read_jenkins=reader)
    assert counts["stale_chunks"] >= 1
    gone = store.find(knowledge.DOCS, {"source": "jenkins:zorblax-deploy"})
    assert gone and all(d["stale"] and d["text"] == "" and d.get("stale_at") for d in gone)
    knowledge._INDEX.clear()
    assert not any("zorblax" in (h["text"] + h["source"]) for h in retrieve("zorblax deploy pipeline", store=store))
    assert _live(store, "jenkins:keep-deploy")


def test_failed_job_listing_marks_nothing_stale():
    store = MemoryDocStore()
    refresh(_providers(["keep-deploy"]), _registry(), store, read_jenkins=CountingReader())
    broken = _providers([])
    broken.jobs = lambda: Listing(items=[], error="HTTPError")
    refresh(broken, _registry(), store, read_jenkins=CountingReader())
    assert _live(store, "jenkins:keep-deploy")


def test_stale_source_comes_back_live_and_stale_at_is_kept():
    store = MemoryDocStore()
    save_chunks("code:a.py", "code", "a.py", "def gone(): pass", store)
    assert mark_unseen_stale(store, "code:", set()) == 1
    first = store.get(knowledge.DOCS, knowledge._doc_id("code:a.py", 0))["stale_at"]
    assert mark_unseen_stale(store, "code:", set()) == 0
    assert store.get(knowledge.DOCS, knowledge._doc_id("code:a.py", 0))["stale_at"] == first
    save_chunks("code:a.py", "code", "a.py", "def back(): pass", store)
    row = store.get(knowledge.DOCS, knowledge._doc_id("code:a.py", 0))
    assert row["stale"] is False and row["stale_at"] is None and row["text"]


def test_hotfix_query_finds_the_patch_doc():
    store = MemoryDocStore()
    save_chunks("code:patch.md", "code", "Patch flow", "The patch build job builds one patched image from the patch branch and deploys it.", store)
    save_chunks("code:grafana.md", "code", "Dashboards", "Grafana dashboards show container metrics and alert rules.", store)
    knowledge._INDEX.clear()
    hits = retrieve("how do we ship a hotfix", store=store)
    assert hits and hits[0]["source"] == "code:patch.md"


def test_synonyms_and_stemming():
    q = expand_query("rolling back the deployed k8s certs")
    assert q["deploy"] == 1.0 and q.get("releas") == knowledge.SYNONYM_WEIGHT
    assert "kubernet" in q and "tl" not in q and "tls" in q
    assert knowledge._stem("deploying") == knowledge._stem("deploys") == knowledge._stem("deployed") == "deploy"
    assert knowledge._stem("patches") == "patch" and knowledge._stem("releases") == knowledge._stem("release")


def test_ensure_indexes_is_idempotent_and_best_effort():
    created: list[tuple[str, str]] = []

    class Coll:
        def __init__(self, name):
            self.name = name

        def create_index(self, keys, **opts):
            if opts.get("expireAfterSeconds") and self.name == "knowledge_docs" and created.count((self.name, opts["name"])) >= 1:
                raise RuntimeError("IndexOptionsConflict")
            created.append((self.name, opts["name"]))

    from app.decide.store import INDEX_SPECS

    db = {n: Coll(n) for n in {spec[0] for spec in INDEX_SPECS}}
    first = ensure_indexes(db)
    assert all(v == "ok" for v in first.values())
    assert ("knowledge_docs", "stale_at_ttl") in created and ("run_gates", "decision_id_1") in created
    second = ensure_indexes(db)  # one failing index is logged, the rest still run
    assert second["knowledge_docs.stale_at_ttl"].startswith("error") and second["decisions.chat_id_1"] == "ok"


def test_time_budget_defers_jobs_without_reading():
    store = MemoryDocStore()
    reader = CountingReader()
    stats = refresh_job_configs(["a", "b", "c"], store, reader, budget_seconds=0, concurrency=2)
    # Budget spent before any read starts: every job waits for the next refresh and nothing is written.

    assert stats["read"] == 0 and stats["deferred"] == 3 and store.find(knowledge.DOCS, {}) == []
