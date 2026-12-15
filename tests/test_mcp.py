"""The MCP catalogue plans an investigation from real tools and refuses anything else."""

from app.agents.operations.graphs import build_operations_plan, execute_ops_step
from app.connectors.mocks import MockWorld
from app.mcp.server import call_tool, handle, investigation_steps, list_tools
from app.policy.engine import Principal
from app.store.memory import MemoryStore


def test_member_catalogue_is_reads_only():
    names = [tool["name"] for tool in list_tools("member")]
    assert names == ["obs.service_health", "logs.search", "prom.query"]
    assert "vm.status" not in names


def test_admin_catalogue_includes_vm_and_azure():
    names = [tool["name"] for tool in list_tools("admin")]
    assert "vm.status" in names
    assert "azure.health" in names
    assert "cost.query" in names


def test_investigation_for_any_question_uses_the_catalogue():
    steps = investigation_steps("what happened to email overnight", "email", "email", "member")
    tools = [step["tool"] for step in steps]
    assert tools == ["obs.service_health", "logs.search", "prom.query"]
    admin = [step["tool"] for step in investigation_steps("why is email slow", "email", "email", "admin")]
    assert "azure.health" in admin
    assert "vm.status" in admin


def test_unknown_tool_and_bad_unit_do_not_run():
    world = MockWorld()
    unknown = call_tool("shell.exec", {"command": "rm -rf /"}, world, role="admin")
    assert unknown["ok"] is False
    rejected = call_tool("vm.status", {"unit": "app; reboot"}, world, role="admin")
    assert rejected["ok"] is False
    assert "safe name" in rejected["summary"]


def test_health_step_does_not_invent_a_cause():
    world = MockWorld()
    store = MemoryStore()
    principal = Principal(user_id="u", role="admin", email="a@b.c", name="A")
    plan = build_operations_plan("investigate", "why is sptsbackend slow", None, world, None, principal)
    step = plan["steps"][0]
    result = execute_ops_step(step, world, store, "run-1", plan)
    blob = str(result) + str(store.find("investigations", run_id="run-1"))
    assert "Recent patch coincides" not in blob
    assert "0.72" not in blob
    assert "unmonitored" in result["summary"] or "Health endpoint" in result["summary"]


def test_jsonrpc_lists_tools():
    payload = handle("tools/list", {}, MockWorld(), role="member")
    assert payload["tools"][0]["name"] == "obs.service_health"
    assert "inputSchema" in payload["tools"][0]
    init = handle("initialize", {}, MockWorld(), role="admin")
    assert init["protocolVersion"] == "2024-11-05"
