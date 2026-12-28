"""What runs without an approval, what is refused outright, and when a change or a deploy counts as working."""

from __future__ import annotations

import pytest

from app.agentic import selfcheck, watch
from app.connectors import aws
from app.decide.ops import az_tier
from app.decide.planner import ssh_tier
from test_agentic import ADMIN, Console, loops, rollback_steps, store  # noqa: F401


@pytest.mark.parametrize(
    "command",
    [
        # Files of passwords, keys and sign-ins, however they are spelled.
        "cat /etc/shadow", "cat /etc/shad*", "cat /etc/{shadow,passwd}", "sudo cat /proc/1/environ", "docker ps | grep x -f /etc/shadow",
        "cat /home/a/.aws/credentials", "cat /etc/ssl/private/a.key", "tail -n 5 /root/.bash_history",
        # A refused command inside another one.
        "bash -c 'rm -rf /etc'", "nohup rm -rf /home", "timeout 5 rm -rf /etc", "env A=b rm -rf /etc", "sudo -u root rm -rf /etc",
        "docker exec api sh -c 'rm -rf /etc'", "/bin/rm -rf /etc",
        # Filters that write a file or run a program.
        "ps aux | awk 'BEGIN{system(\"reboot\")}'", "ps aux | sort -o /etc/passwd", "docker ps | uniq a b", "docker logs api | grep x | sh",
        # Losing the server, a database or every container.
        "kill -9 1", "pkill -9 sshd", "iptables -P INPUT DROP", "ufw deny 22", "mv /etc /tmp", "rm -rf /var/lib/mongodb", "rm -rf /home/azureuser",
        "docker run -v /:/h alpine rm -rf /h", "docker run --privileged alpine sh",
    ],
)
def test_never_runs_whoever_approves(command):
    assert ssh_tier(command)[0] == "T3"


@pytest.mark.parametrize(
    "command",
    ["docker exec db psql -c 'DROP DATABASE prod'", "docker exec m mongosh --eval 'db.dropDatabase()'", "redis-cli flushall", "docker network rm x", "git reset --hard",
     "crontab -r", "ufw enable", "find /tmp -name '*.log' -delete", "python3 -c 'print(1)'"],
)
def test_counts_as_a_delete(command):
    assert ssh_tier(command)[0] == "T2"


@pytest.mark.parametrize("command", ["ss -K dst 10.0.0.1", "dmesg -C", "grep -r password /etc", "timeout 5 docker ps", "bash -c 'docker ps'", "docker exec api env"])
def test_is_not_a_plain_read(command):
    assert ssh_tier(command)[0] == "T1"


@pytest.mark.parametrize(
    "command",
    ["docker logs --tail 200 api 2>&1 | grep -E 'error|fail'", "docker logs api | grep -iE \"error|exception\" | tail -50", "grep -E 'a|b' /var/log/syslog", "docker logs api | grep 'a\\|b'",
     "sudo dmesg -T | grep -i oom", "openssl x509 -enddate -noout -in /etc/letsencrypt/live/x/fullchain.pem", "cat /etc/nginx/conf.d/*.conf", "sudo -n docker ps",
     "docker logs api | awk '{print $1}' | sort | uniq -c | sort -rn", "docker logs api | grep -i 'drop table'"],
)
def test_debugging_reads_need_no_approval(command):
    assert ssh_tier(command)[0] == "T0"


@pytest.mark.parametrize(
    "command",
    ["az containerapp secret show -n a", "az containerapp secret list -n a --show-values", "az search admin-key show", "az cognitiveservices account keys list", "az signalr key list",
     "az postgres flexible-server show-connection-string", "az webapp config connection-string list", "az storage account generate-sas",
     "az vm run-command invoke -g a -n b --command-id RunShellScript --scripts 'rm -rf /etc'"],
)
def test_azure_secrets_and_refused_scripts_never_run(command):
    assert az_tier(command)[0] == "T3"


def test_ordinary_container_mounts_are_allowed():
    for command in ("docker run -d -v /data:/data img", "docker run -d -v /:/rootfs:ro cadvisor", "docker run -d -v /home/azureuser/app:/app img"):
        assert ssh_tier(command)[0] == "T1", command
    assert ssh_tier("docker run --mount type=bind,source=/,target=/h alpine sh")[0] == "T3"


def test_azure_reads_that_hold_no_secret_stay_reads():
    for command in ("az keyvault secret list --vault-name v", "az keyvault key list --vault-name v", "az containerapp secret list -n a", "az vm list", "az network public-ip show -n a", "az acr repository show-tags -n a"):
        assert az_tier(command)[0] == "T0", command
    assert az_tier("az webapp config appsettings list -n a -g b")[0] == "T1"
    assert az_tier("az storage blob delete-batch -s c")[0] == "T2"


def test_aws_tiers_and_hidden_values():
    assert aws.tier("sts", "assume_role_with_saml")[0] == "T3"
    assert aws.tier("apigateway", "get_api_keys", {"includeValues": True})[0] == "T3"
    assert aws.tier("codecommit", "get_file")[0] == "T1"
    assert aws.tier("license-manager", "checkout_license")[0] == "T1"
    assert aws.tier("iam", "attach_user_policy")[0] == "T2" and aws.tier("iam", "get_user")[0] == "T0"
    assert aws.tier("ec2", "stop_instances")[0] == "T2" and aws.tier("logs", "stop_query")[0] == "T0"

    class Client:
        def list_functions(self):
            return {"Functions": [{"FunctionName": "f", "Environment": {"Variables": {"DB_PASSWORD": "hunter2"}}}]}

        def describe_task_definition(self):
            return {"taskDefinition": {"containerDefinitions": [{"name": "c", "environment": [{"name": "TOKEN", "value": "hunter2"}]}]}}

    for service, op, name in (("lambda", "list_functions", "DB_PASSWORD"), ("ecs", "describe_task_definition", "TOKEN")):
        shown = str(aws.call(service, op, client_factory=lambda _name: Client())["data"])
        assert "hunter2" not in shown and name in shown


# Self-checks after a change ----------------------------------------------------------------------------------


def judged(kind, text, ok=True, target="api", expect=""):
    return selfcheck.evaluate({"kind": kind, "target": target, "expect": expect}, {"ok": ok, "summary": text})["ok"]


def test_a_container_is_judged_by_its_own_line():
    assert judged("running", "inactive\napi Up 3 seconds\napi-worker Exited (1) 2 hours ago") is True
    assert judged("running", "inactive\napi Exited (1) 3 seconds ago\napi-worker Up 2 hours") is False
    assert judged("running", "inactive\napi-worker Up 2 hours") is None
    assert judged("running", "inactive\napi Up 2 hours (unhealthy)") is False
    assert judged("running", "active\n") is True
    assert judged("stopped", "inactive\napi Exited (0) 1 second ago\napi-worker Up 2 hours") is True
    assert judged("stopped", "inactive\napi Up 2 hours") is False


def test_a_read_that_failed_proves_nothing():
    text = "Connected to x at 10.0.0.4, but the sign-in was rejected. The command did not start."
    assert judged("stopped", text, ok=False) is None and judged("running", text, ok=False) is None
    assert judged("stopped", "could not read") is None
    assert judged("contains", "no crontab line ops-cron:backup", ok=False, expect="ops-cron:backup") is None


def test_a_tag_is_compared_whole():
    assert judged("contains", "TAG = '1.2.3'", expect="1.2") is False
    assert judged("contains", "TAG = '1.2'", expect="1.2") is True
    assert judged("contains", "0 3 * * * x # ops-cron:backup", expect="ops-cron:backup") is True


def test_a_check_command_that_ended_with_an_error_fails():
    assert judged("ok", "Connected to x as y. The command ended with exit code 3.\ninactive") is False
    assert judged("ok", "Connected to x as y. The command finished.\nactive") is True


def test_the_new_site_is_opened_after_an_nginx_change():
    checks = selfcheck.checks_for({"tool": "nginx.site", "tier": "T1", "args": {"machine": "m", "domain": "a.example.com"}})
    assert [c["step"]["args"].get("url") for c in checks if c["step"]["tool"] == "https.check"] == ["https://a.example.com"]


# The watch after a deploy ------------------------------------------------------------------------------------


@pytest.fixture()
def minutes(monkeypatch):
    monkeypatch.setenv("AGENT_WATCH_INTERVAL_SECONDS", "60")
    monkeypatch.setenv("AGENT_WATCH_MINUTES", "10")


def test_the_baseline_has_the_length_of_one_reading(store, minutes):
    # 300 error lines in ten minutes are 30 a minute. 100 a minute is more than three times as many.
    fixes = loops(store, Console(store, errors=[100]))
    doc = fixes.start_watch({"service": "api", "baseline": 300, "rollback": rollback_steps(), "rollback_preapproved": True}, ADMIN)
    assert doc["status"] == "rolled_back"
    assert doc["watch"]["baseline"] == 30
    calm = loops(store, Console(store, errors=[35])).start_watch({"service": "api", "baseline": 300}, ADMIN)
    assert calm["status"] == "healthy"


def test_a_silent_service_is_not_called_healthy(store, minutes):
    base = Console(store)

    def silent(step, context):
        if step["tool"] == "obs.error_rate":
            return {"ok": True, "summary": "error_lines=0 window=1m total_lines=0 containers="}
        if step["tool"] == "obs.service_health":
            return {"ok": True, "summary": "api is unmonitored."}
        return base(step, context)

    assert loops(store, silent).start_watch({"service": "api", "baseline": 0}, ADMIN)["status"] == "unverified"


def test_the_watch_claims_only_what_it_read(minutes):
    said = watch.judge(5, [{"errors": 3, "healthy": None}] * 3)
    assert said["verified"] and "gave no reading" in said["reason"]


# The planning prompt -----------------------------------------------------------------------------------------


def test_the_unchanged_start_of_the_prompt_is_cached_on_bedrock_only(monkeypatch):
    from langchain_aws.chat_models.bedrock_converse import _messages_to_bedrock
    from langchain_core.messages import HumanMessage

    from app.decide.slots import system_message

    model = type("ChatBedrockConverse", (), {})()
    _, system = _messages_to_bedrock([system_message(model, "rules", "snapshot", "excerpts"), HumanMessage(content="q")])
    assert [next(iter(block)) for block in system] == ["text", "cachePoint", "text", "cachePoint", "text"]
    assert system_message(object(), "rules", "snapshot").content == "rulessnapshot"
    monkeypatch.setenv("DECIDE_PROMPT_CACHE", "off")
    assert system_message(model, "rules", "snapshot").content == "rulessnapshot"


def test_a_containers_own_name_settles_the_service():
    from app.decide.claude_planner import named_by_alias
    from app.decide.providers import mock_providers
    from app.decide.snapshot import build_snapshot
    from app.registry.schema import current_registry

    snap = build_snapshot(mock_providers(), current_registry(), {}, {"machines": [], "servers": []})
    assert named_by_alias("restart sproutsbackend on sprouts-test-app", snap) == {"sptsbackend"}
    assert named_by_alias("is the sprouts backend healthy?", snap) == {"sptsbackend"}
    assert named_by_alias("restart the gtm backend", snap) == {"sprouts-gtm-backend"}
    assert named_by_alias("restart the backend", snap) == set()


def test_a_refused_sudo_docker_plan_is_told_how_to_write_it():
    from app.decide.claude_planner import Arg, PlanOut, Step, check_plan

    def errors(command):
        step = Step(tool="vm.ssh", args=[Arg(name="machine", value="m"), Arg(name="command", value=command)], confidence=100)
        return " ".join(check_plan(PlanOut(intent="operate", kind="plan", steps=[step]), {"machines": {"machine:m": {}}}, "clean up unused docker images on m"))

    assert "write it without" in errors("sudo docker image prune -a -f")
    assert "write it without" not in errors("sudo docker volume prune -f")
    assert "refused" not in errors("docker image prune -a -f")


def test_every_container_of_a_list_is_checked():
    for targets in ("sprouts-redis,sproutsbackend", "sprouts-redis||sproutsbackend"):
        checks = selfcheck.checks_for({"tool": "vm.containers", "tier": "T1", "args": {"machine": "m", "action": "restart", "targets": targets}})
        assert [c["step"]["args"]["service"] for c in checks if c["kind"] == "running"] == ["sprouts-redis", "sproutsbackend"]
