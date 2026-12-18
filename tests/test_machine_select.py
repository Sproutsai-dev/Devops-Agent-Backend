"""A question picks one tagged VM. A missing Jenkins job clones the running container."""

from app.connectors.mocks import MockWorld
from app.fleet.machines import select_machine
from app.llm.gateway import route_prompt
from app.policy.engine import PolicyEngine, Principal
from app.runtime.engine import Runtime


def test_prod_consumer_selects_the_prod_app_vm():
    machine = select_machine("spin another match consumer in prod vm")
    assert machine["id"] == "sprouts-prod-app"
    assert machine["pem"] == "prod-app-server_key.pem"
    assert "prod" in machine["tags"]
    assert "app" in machine["tags"]


def test_database_question_selects_the_db_pem():
    machine = select_machine("check the prod database")
    assert machine["id"] == "sprouts-prod-db"
    assert machine["pem"] == "sprouts-prod-db_key.pem"


def test_metantz_selects_its_own_pem():
    machine = select_machine("check the metantz prod consumer")
    assert machine["id"] == "metantz-prod-app"
    assert machine["pem"] == "metantz-prod-app-server_key.pem"


def test_metantz_without_prod_never_reaches_production():
    # There is no metantz test server, so a test question stays on a test VM.
    machine = select_machine("spin another metantz consumer")
    assert machine["env"] == "test"


def test_spin_consumer_routes_to_consumer_create():
    routed = route_prompt("spin another match consumer in prod vm")
    assert routed["workflow"] == "consumer_create"


def test_patch_that_mentions_a_consumer_stays_a_release():
    routed = route_prompt("Create patch release pipelines for Linkedin Parser and the parser consumer")
    assert routed["workflow"] == "pipeline_create"


def test_missing_jenkins_job_prepares_a_clone_from_the_running_container():
    world = MockWorld()
    world.vm.containers.append(
        {
            "name": "match-consumer",
            "image": "sproutsai1.azurecr.io/queue-manager-nlp-match:GOLD",
            "status": "Up 2 hours",
            "ports": ["8080/tcp"],
            "env_keys": ["QUEUE_URL"],
            "mounts": ["/opt/app/config:/config"],
            "network": "bridge",
            "restart": "always",
        }
    )
    runtime = Runtime(world=world, policy=PolicyEngine(), shadow=True)
    admin = Principal(user_id="u", role="admin", email="a@b.c", name="A")
    packed = runtime.start_prompt("spin another match consumer in prod vm", admin)
    run = packed["run"]
    assert run["plan"]["machine"] == "sprouts-prod-app"
    assert run["plan"]["machine_pem"] == "prod-app-server_key.pem"
    tools = [step["tool"] for step in run["plan"]["steps"]]
    assert "logs.search" not in tools
    assert "vm.replay" not in tools
    assert "vm.inspect" in tools
    assert "vm.clone" in tools
    assert run["state"] == "awaiting_approval"
