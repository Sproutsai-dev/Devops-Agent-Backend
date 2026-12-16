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


def test_job_without_a_run_command_uses_the_running_container():
    world = MockWorld()
    world.jenkins.seed_job(
        "software-stack-pipelines/Email-Dev-Deploy",
        script="<project><builders><hudson.tasks.Shell><command>echo build</command></hudson.tasks.Shell></builders></project>",
    )
    world.vm.containers.append(
        {
            "name": "email-consumer",
            "image": "email:GOLD",
            "status": "Up 1 hour",
            "ports": [],
            "env_keys": [],
            "mounts": [],
            "network": "bridge",
            "restart": "always",
        }
    )
    runtime = Runtime(world=world, policy=PolicyEngine(), shadow=True)
    admin = Principal(user_id="u", role="admin", email="a@b.c", name="A")
    packed = runtime.start_prompt("create a second consumer for email", admin)
    run = packed["run"]
    tools = [step["tool"] for step in run["plan"]["steps"]]
    assert "vm.replay" not in tools
    assert "vm.inspect" in tools
    assert "vm.clone" in tools
    assert run["plan"]["machine"] == "sprouts-test-app"
    assert run["state"] == "succeeded"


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
    assert "logs.search" not in tools
    assert "obs.service_health" not in tools
    assert "vm.replay" in tools
    assert "vm.inspect" not in tools
    assert "vm.clone" not in tools
    replay = next(step for step in run["plan"]["steps"] if step["tool"] == "vm.replay")
    assert replay["args"]["command"].startswith("docker run")
    assert "rm -rf" not in replay["args"]["command"]
    # The test app VM is the staging machine, so this write does not wait for an admin.
    assert run["plan"]["machine"] == "sprouts-test-app"
    assert run["state"] == "succeeded"
