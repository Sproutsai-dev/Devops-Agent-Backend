"""A consumer plan is the Jenkins command, and the reads run together."""

from app.connectors.mocks import MockWorld
from app.llm.gateway import route_prompt
from app.mcp.pipeline import extract_shell_commands, replay_block_reason
from app.policy.engine import PolicyEngine, Principal
from app.runtime.engine import Runtime


CONFIG = """
<project><builders><hudson.tasks.Shell>
<command>docker run --name email-consumer email:GOLD</command>
</hudson.tasks.Shell>
<hudson.tasks.Shell>
<command>rm -rf /</command>
</hudson.tasks.Shell></builders></project>
"""


def test_extracts_shell_blocks_and_blocks_a_wipe():
    commands = extract_shell_commands(CONFIG)
    assert commands[0].startswith("docker run")
    assert replay_block_reason(commands[0], commands) is None
    assert "blocked" in (replay_block_reason(commands[1], commands) or "")
    assert replay_block_reason("docker run extra", commands)


def test_create_consumer_routes_to_its_own_workflow():
    routed = route_prompt("create a second consumer for email")
    assert routed["workflow"] == "consumer_create"


def test_plan_quotes_the_pipeline_and_waits_to_run_it():
    world = MockWorld()
    world.jenkins.seed_job("NLP-prod/Email-Prod-CloudRun-Deploy", script=CONFIG)
    runtime = Runtime(world=world, policy=PolicyEngine(), shadow=True)
    admin = Principal(user_id="u", role="admin", email="a@b.c", name="A")
    packed = runtime.start_prompt("create a second consumer for email", admin)
    run = packed["run"]
    tools = [step["tool"] for step in run["plan"]["steps"]]
    assert "jenkins.pipeline" in tools
    assert "obs.service_health" in tools
    assert "vm.replay" in tools
    replay = next(step for step in run["plan"]["steps"] if step["tool"] == "vm.replay")
    assert replay["args"]["command"].startswith("docker run")
    assert "rm -rf" not in replay["args"]["command"]
    assert run["state"] == "awaiting_approval"
