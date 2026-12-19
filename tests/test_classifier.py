"""Tier classifier tests (section 20): shell tricks, --yes, key paths, per-system verbs."""

from app.policy.classifier import RiskTier, classify


def test_shell_metacharacters_blocked():
    for cmd in ["ls | cat", "rm -rf /", "echo $(whoami)", "cat `id`", "true && rm -rf /", "false; reboot"]:
        assert classify(cmd, system="vm").tier == RiskTier.T3


def test_azure_verbs():
    assert classify(["az", "acr", "repository", "show-tags"], system="azure").tier == RiskTier.T0
    assert classify(["az", "vm", "create", "-n", "x"], system="azure").tier == RiskTier.T1
    assert classify(["az", "acr", "repository", "untag"], system="azure").tier == RiskTier.T2
    assert classify(["az", "vm", "create", "--yes"], system="azure").tier == RiskTier.T2
    assert classify(["az", "mystery", "frobnicate"], system="azure").tier == RiskTier.T1


def test_key_paths_are_t3():
    assert classify(["cat", "/home/jenkins/.ssh/id_rsa"], system="vm").tier == RiskTier.T3
    assert classify(["cat", "deploy.pem"], system="vm").tier == RiskTier.T3
    assert classify(["cat", "service-key.json"], system="vm").tier == RiskTier.T3
    assert classify(["cat", ".env"], system="vm").tier == RiskTier.T3


def test_vm_allow_list():
    assert classify(["uptime"], system="vm").tier == RiskTier.T0
    assert classify(["docker", "ps"], system="vm").tier == RiskTier.T0
    assert classify(["cat", "/var/log/syslog"], system="vm").tier == RiskTier.T0
    assert classify(["docker", "rm", "abc"], system="vm").tier == RiskTier.T2
    # sudo in front of an allow-listed read stays a read; sudo in front of a change still raises it.
    assert classify(["sudo", "uptime"], system="vm").tier == RiskTier.T0
    assert classify(["sudo", "systemctl", "restart", "nginx"], system="vm").tier == RiskTier.T2
    assert classify(["nvidia-smi"], system="vm").tier == RiskTier.T0
    assert classify(["nvidia-smi", "-r"], system="vm").tier == RiskTier.T1
    assert classify(["docker", "image", "prune", "-f"], system="vm").tier == RiskTier.T2


def test_github_force_push_blocked():
    assert classify(["push", "--force"], system="github").tier == RiskTier.T3
    assert classify(["cherry-pick", "abc"], system="github").tier == RiskTier.T1


def test_jenkins_delete_blocked():
    assert classify(["delete_job"], system="jenkins").tier == RiskTier.T3
    assert classify(["build"], system="jenkins").tier == RiskTier.T1
    assert classify(["get_config"], system="jenkins").tier == RiskTier.T0


def test_never_touch_job():
    assert classify(["build"], system="jenkins", job="Fetch-ProdJobs-Tags").tier == RiskTier.T3
    assert classify(["build"], system="jenkins", job="nlp-preprod-pipelines/x").tier == RiskTier.T3


def test_obs_silence_is_t1():
    assert classify(["query"], system="prometheus").tier == RiskTier.T0
    assert classify(["create_silence"], system="alertmanager").tier == RiskTier.T1
