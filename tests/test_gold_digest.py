"""single_service_release promotes exactly the :latest digest read when the plan was made, and checks GOLD before Jenkins deploys."""
from app.agents.release.graphs import build_release_plan, execute_step
from app.connectors.mocks import MockWorld
from app.registry.schema import load_registry
from app.store.memory import MemoryStore


def _plan(world):
    registry = load_registry()
    svc = registry.resolve("assessment-service")
    return svc, build_release_plan("single_service_release", "release assessment-service", svc, world, registry)


def _step(plan, tool, script=None):
    return next(s for s in plan["steps"] if s["tool"] == tool and (script is None or s.get("args", {}).get("script") == script))


def test_latest_digest_is_pinned_and_promoted():
    world, store = MockWorld(), MemoryStore()
    svc, plan = _plan(world)
    pinned = world.acr.get_digest(svc.acr_repo, "latest")
    old_gold = world.acr.get_digest(svc.acr_repo, "GOLD")
    assert plan["latest"] == pinned and _step(plan, "vm.run_script")["args"]["digest"] == pinned
    # A newer build moves :latest after approval. The approved digest is still the one promoted.
    world.acr.set_tag(svc.acr_repo, "latest", "sha256:" + "b" * 64)
    assert execute_step(_step(plan, "vm.run_script"), world, store, "r1", plan)["ok"]
    assert world.acr.get_digest(svc.acr_repo, "GOLD") == pinned
    image = [i for i in store.find("images", run_id="r1") if i.get("source_tag") == "latest"][0]
    assert image["previous_digest"] == old_gold and image["deployed_digest"] == pinned
    assert execute_step(_step(plan, "acr.verify_digest"), world, store, "r1", plan)["ok"]


def test_gold_moved_after_retag_stops_before_deploy():
    world, store = MockWorld(), MemoryStore()
    svc, plan = _plan(world)
    execute_step(_step(plan, "vm.run_script"), world, store, "r2", plan)
    world.acr.set_tag(svc.acr_repo, "GOLD", "sha256:" + "c" * 64)
    out = execute_step(_step(plan, "acr.verify_digest"), world, store, "r2", plan)
    assert not out["ok"] and "not the approved digest" in out["summary"]


def test_no_latest_digest_changes_nothing():
    world, store = MockWorld(), MemoryStore()
    svc, _ = _plan(world)
    world.acr.repos[svc.acr_repo].pop("latest")
    _, plan = _plan(world)
    gold = world.acr.get_digest(svc.acr_repo, "GOLD")
    out = execute_step(_step(plan, "vm.run_script"), world, store, "r3", plan)
    assert not out["ok"] and world.acr.get_digest(svc.acr_repo, "GOLD") == gold
