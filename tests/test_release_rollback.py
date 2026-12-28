"""The automatic rollback of a release: what the approval covers, what it never covers, and plans that are not cut short."""

from __future__ import annotations

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.decide.gates import GATES, MAX_ROLLBACKS_PER_JOB, authorize_rollback
from app.decide.providers import mock_providers, set_providers
from app.decide.service import MAX_RELEASE_STEPS, DecisionError, DecisionService, set_service
from app.decide.store import MemoryDocStore, set_default_store

ADMIN = {"user_id": "admin-1", "role": "admin", "email": "admin@example.com"}
MEMBER = {"user_id": "member-1", "role": "member", "email": "member@example.com"}
JOB = "production/SproutsBackend-Prod-Deploy"
OLD, GOLD, BAD = (f"sha256:{c * 64}" for c in "abc")


@pytest.fixture()
def store(monkeypatch):
    monkeypatch.delenv("RELEASE_AUTO_ROLLBACK", raising=False)
    st = MemoryDocStore()
    set_default_store(st)
    yield st
    set_default_store(None)


def gate(st, **over):
    steps = [
        {"id": 1, "tool": "jenkins.set_tag", "write": True, "job": JOB},
        {"id": 2, "tool": "jenkins.build", "write": True, "job": JOB},
        {"id": 3, "tool": "jenkins.build", "write": True, "job": "production/SproutsFrontend-Prod-Deploy"},
        {"id": 4, "tool": "obs.verify_release", "write": False, "job": ""},
    ]
    st.put(GATES, "r1", {"state": "approved", "requested_by": "member-1", "approved_by": "admin-1", "steps": steps, "authorized": [{"step": 1}, {"step": 2}], **over})


def ask(st, by=ADMIN, run="r1", **over):
    request = {"job": JOB, "tag": "0.01.28.03", "digest": OLD, "gold_digest": GOLD, "failing_digest": BAD, "reason": "crash", **over}
    return authorize_rollback(run, request, by, st)


def test_an_approved_release_may_go_back_and_it_is_recorded(store):
    gate(store)
    assert ask(store)["ok"] is True
    row = store.get(GATES, "r1")["rollbacks"][0]
    assert (row["job"], row["tag"], row["approved_by"]) == (JOB, "0.01.28.03", "admin-1")


def test_a_stable_gold_image_is_a_good_way_back(store):
    gate(store)
    assert ask(store, digest=GOLD)["ok"] is True
    assert ask(store)["ok"] is True
    assert [row["is_gold"] for row in store.get(GATES, "r1")["rollbacks"]] == [True, False]


@pytest.mark.parametrize(
    "over, words",
    [
        ({"digest": GOLD, "failing_digest": GOLD}, "failing"),
        ({"digest": BAD}, "failing"),
        ({"digest": ""}, "no digest"),
        ({"tag": "GOLD"}, "not a fixed version tag"),
        ({"tag": "latest"}, "not a fixed version tag"),
        ({"tag": "1.0; reboot"}, "not a fixed version tag"),
        ({"job": "production/SproutsFrontend-Prod-Deploy"}, "was not deployed by this run"),
        ({"job": "production/Unknown-Prod-Deploy"}, "was not deployed by this run"),
        ({"job": ""}, "was not deployed by this run"),
        ({"adds_tag": True}, "named after its image"),
    ],
)
def test_unsafe_requests_are_refused(store, over, words):
    gate(store)
    answer = ask(store, **over)
    assert answer["ok"] is False and words in answer["reason"]
    assert not store.get(GATES, "r1").get("rollbacks")


@pytest.mark.parametrize("state", ["awaiting_approval", "rejected", "aborted", "succeeded"])
def test_only_an_open_approved_run(store, state):
    gate(store, state=state)
    assert ask(store)["ok"] is False


def test_other_people_and_unknown_runs_are_refused(store):
    gate(store)
    assert ask(store, by=MEMBER)["ok"] is True  # the person who asked for this release
    assert ask(store, by={"user_id": "someone", "role": "member"})["ok"] is False
    assert ask(store, run="nope")["ok"] is False


def test_the_switches_stop_it(store, monkeypatch):
    from app.decide import gates

    gate(store)
    monkeypatch.setenv("RELEASE_AUTO_ROLLBACK", "off")
    assert "turned off" in ask(store)["reason"]
    monkeypatch.delenv("RELEASE_AUTO_ROLLBACK")
    monkeypatch.setattr(gates, "system_state", lambda *_: {"kill_switch": True, "live_writes": True})
    assert "kill switch" in ask(store)["reason"]


def test_a_job_is_not_rolled_back_forever(store):
    gate(store)
    for _ in range(MAX_ROLLBACKS_PER_JOB):
        assert ask(store)["ok"] is True
    assert "already rolled back" in ask(store)["reason"]


# Plans --------------------------------------------------------------------------------------------


@pytest.fixture()
def service(store):
    providers = mock_providers()
    set_providers(providers)
    made = DecisionService(store=store, providers=providers, model=None, saver=InMemorySaver())
    set_service(made)
    yield made
    set_providers(None)
    set_service(None)


def test_a_full_production_release_keeps_every_service(service):
    d = service.decide("c1", "perform a full production release", ADMIN)
    assert d["workflow"] == "full_production_release"
    jobs = [job for svc in service.registry.services.values() for job in svc.prod_deploy_jobs]
    steps = [step for job in jobs for step in ({"tool": "jenkins.set_tag", "job": job, "args": {"TAG": "GOLD"}}, {"tool": "jenkins.build", "job": job, "args": {"TAG": "GOLD"}})]
    steps.append({"tool": "obs.verify_release", "args": {}})
    out = service.submit_steps(d["id"], steps)
    assert out["ok"] is True, out
    assert [s["job"] for s in out["steps"]] == [s.get("job", "") for s in steps]
    with pytest.raises(DecisionError):
        service.submit_steps(d["id"], steps[:1] * (MAX_RELEASE_STEPS + 1))


def test_only_a_full_production_release_runs_the_two_release_scripts(service):
    def script(**over):
        return {"tool": "vm.run_script", "args": {"machine": "sprouts-test-db", "name": "azure-release.sh", "tag": "release/0.01.29", **over}}

    full = service.decide("c1", "perform a full production release", ADMIN)
    assert service.submit_steps(full["id"], [script(name="release_branch.sh"), script()])["ok"] is True
    for wrong in ({"machine": "sprouts-prod-app"}, {"name": "azure-docker-registry-cleanup.sh"}, {"tag": "release/0.01.29; reboot"}):
        assert service.submit_steps(full["id"], [script(**wrong)])["ok"] is False
    single = service.decide("c2", "do a full release for assessment service", ADMIN)
    assert service.submit_steps(single["id"], [script()])["ok"] is False


def test_other_plans_keep_their_limit(service):
    d = service.decide("c1", "what is the patch branch", ADMIN)
    out = service.submit_steps(d["id"], [{"tool": "release.branch"}] * 12)
    assert len(out["steps"]) == 8
