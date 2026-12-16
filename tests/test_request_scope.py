"""A sign-in stays a sign-in. A release stays a release. The two do not share a plan."""

from app.agents.operations.graphs import build_operations_plan
from app.connectors.mocks import MockWorld
from app.llm.gateway import route_prompt
from app.policy.engine import Principal


def _tools(prompt: str) -> list[str]:
    routed = route_prompt(prompt)
    if routed["workflow"] in {"ssh", "clarify"}:
        plan = build_operations_plan(routed["workflow"], prompt, None, MockWorld(), None, Principal("a", "admin"))
        return [step["tool"] for step in plan["steps"]]
    return [routed["workflow"] or ""]


def test_ssh_is_not_a_release_or_investigation():
    routed = route_prompt("SSH into my SproutsAI production application server.")
    assert routed["workflow"] == "ssh"
    assert routed["agent"] == "operations"
    assert "jenkins" not in _tools("SSH into my SproutsAI production application server.")[0]
    assert _tools("SSH into my SproutsAI production application server.") == ["vm.ssh"]


def test_ssh_docker_is_one_ssh_step():
    plan_tools = _tools("SSH into my SproutsAI production application server and show Docker containers.")
    assert plan_tools == ["vm.ssh"]


def test_patch_release_stays_a_release():
    routed = route_prompt("Patch release Sprouts backend.")
    assert routed["agent"] == "release"
    assert routed["workflow"] == "patch_release"


def test_investigation_is_not_a_release():
    routed = route_prompt("Why is my SproutsAI backend slow?")
    assert routed["workflow"] == "investigate"
    assert routed["agent"] == "operations"


def test_ambiguous_server_asks():
    routed = route_prompt("Connect to my production server.")
    assert routed["workflow"] == "clarify"


def test_second_run_does_not_keep_the_release():
    first = route_prompt("Patch release Sprouts backend.")
    second = route_prompt("SSH into my SproutsAI production application server.")
    assert first["workflow"] == "patch_release"
    assert second["workflow"] == "ssh"


def test_consumer_and_pipeline_routes_still_hold():
    assert route_prompt("spin another match consumer in prod vm")["workflow"] == "consumer_create"
    assert route_prompt("Create patch release pipelines for Linkedin Parser and the parser consumer")["workflow"] == "pipeline_create"
