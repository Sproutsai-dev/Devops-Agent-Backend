"""Acceptance scenarios AT-1 to AT-16 against mocks (section 20, table 35)."""

import pytest

from app.llm.detect import detect_provider
from app.policy.engine import Principal
from app.registry.discover import discover_registry, extract_from_script
from app.runtime.engine import Runtime


def rt():
    return Runtime(shadow=True)


def admin():
    return Principal("u_admin", "admin", name="Asha")


def member():
    return Principal("u_member", "member", name="Dev")


def test_at1_member_staging():
    r = rt()
    data = r.start_prompt("Deploy sptsbackend to staging", member())
    assert data["run"]["state"] == "succeeded"
    assert data["run"]["services"] == ["sptsbackend"]
    jobs = [b["job"] for b in r.store.find("jenkins_builds")]
    assert jobs == ["software-stack-pipelines/SproutsBackend-Dev-Deploy"]
    with pytest.raises(PermissionError, match="already decided"):
        r.approve(data["run"]["run_id"], member(), plan_hash_value=data["run"]["plan"]["hash"])


def test_enrichment_staging_uses_dev_deploy():
    r = rt()
    data = r.start_prompt("deploy enrichment service in staging", member())
    assert data["run"]["services"] == ["sprouts-enrichment"]
    assert data["run"]["state"] == "succeeded"
    jobs = [b["job"] for b in r.store.find("jenkins_builds")]
    assert jobs == ["software-stack-pipelines/Enrichment-Dev-Deploy"]
    assert "Enrichment-New-Dev-Deploy" not in jobs


def test_approve_cannot_replay_a_finished_plan():
    r = rt()
    data = r.start_prompt("Deploy sptsbackend to staging", member())
    plan_hash = data["run"]["plan"]["hash"]
    run_id = data["run"]["run_id"]
    assert data["run"]["state"] == "succeeded"
    with pytest.raises(PermissionError, match="already decided"):
        r.approve(run_id, admin(), plan_hash_value=plan_hash)
    assert len(r.store.find("jenkins_builds")) == 1


def test_at1_member_production_refused():
    r = rt()
    data = r.start_prompt("Do a full release for assessment service", member())
    assert data["run"]["state"] == "failed"


def test_at2_member_candidate_platform():
    r = rt()
    data = r.start_prompt("Deploy frauddetection-cv to candidate platform", member())
    assert data["run"]["state"] == "succeeded"
    with pytest.raises(PermissionError, match="already decided"):
        r.approve(data["run"]["run_id"], member(), plan_hash_value=data["run"]["plan"]["hash"])
    jobs = [b["job"] for b in r.store.find("jenkins_builds")]
    assert "candidate-platform/FraudDetectionCV-CP-Staging-Build" in jobs
    assert "candidate-platform/FraudDetectionCV-CP-Staging-Deploy" in jobs


def test_at3_patch_resume_match_both_jobs():
    r = rt()
    data = r.start_prompt("Patch release resume match", admin())
    plan = data["run"]["plan"]
    assert plan["new_tag"] == "0.01.28.03"
    data = r.approve(data["run"]["run_id"], admin(), plan_hash_value=plan["hash"])
    assert data["run"]["state"] == "succeeded"
    builds = r.store.find("jenkins_builds")
    jobs = [b["job"] for b in builds]
    assert "NLP-prod/ResumeMatch-Prod-Deploy" in jobs
    assert "NLP-prod/ResumeMatch-Prod-Deepseek-Deploy" in jobs
    # The patch job and both production jobs receive the new tag and the release branch as parameters.
    for build in builds:
        assert build["params"].get("TAG") == "0.01.28.03"
        assert build["params"].get("BRANCH") == "release/0.01.28"


def test_at4_cherry_pick_conflict():
    r = rt()
    data = r.start_prompt("Cherry-pick deadbeef into the latest release branch", admin())
    data = r.approve(data["run"]["run_id"], admin(), plan_hash_value=data["run"]["plan"]["hash"])
    assert data["run"]["state"] == "awaiting_input"
    assert data["questions"]


def test_at5_single_service_assessment():
    r = rt()
    data = r.start_prompt(
        "Connect to sprouts test db, find the latest assessment image and make a full release for that service",
        admin(),
    )
    data = r.approve(data["run"]["run_id"], admin(), plan_hash_value=data["run"]["plan"]["hash"])
    assert data["run"]["state"] == "succeeded"
    images = r.store.find("images")
    assert images
    assert images[-1]["deployed_tag"] == "GOLD"


def test_at6_gtm_individual():
    r = rt()
    data = r.start_prompt("Deploy prod gtm backend", admin())
    data = r.approve(data["run"]["run_id"], admin(), plan_hash_value=data["run"]["plan"]["hash"])
    jobs = [b["job"] for b in r.store.find("jenkins_builds")]
    assert jobs == ["production/Sprouts-GTM-Backend-Prod-Deploy"]


def test_full_release_updates_every_prod_job_then_passes_tag_and_branch():
    r = rt()
    data = r.start_prompt("Run the production release for 0.01.29", admin())
    data = r.approve(data["run"]["run_id"], admin(), plan_hash_value=data["run"]["plan"]["hash"])
    assert data["run"]["state"] == "succeeded"
    plan = data["run"]["plan"]
    # Scripts still receive the versioned ACR tag. Jenkins prod jobs deploy GOLD.
    assert plan["tag"] == "release-0.01.29"
    assert plan["deploy_tag"] == "GOLD"
    builds = r.store.find("jenkins_builds")
    jobs = [b["job"] for b in builds]
    assert "production/SproutsBackend-Prod-Deploy" in jobs
    assert "NLP-prod/Assessment-Service-Prod-Deploy" in jobs
    assert "NLP-prod/ResumeMatch-Prod-Deploy" in jobs
    assert "NLP-prod/ResumeMatch-Prod-Deepseek-Deploy" in jobs
    assert "production/Sprouts-GTM-Backend-Prod-Deploy" not in jobs
    assert "Release/Prod-Deployments-Trigger" not in jobs
    for build in builds:
        assert build["params"].get("TAG") == "GOLD"
        assert build["params"].get("BRANCH") == "release/0.01.29"
    for job in jobs:
        assert r.world.jenkins.jobs[job]["tag"] == "GOLD"


def test_parameter_default_is_a_valid_tag_line():
    from app.connectors.jenkins_config import rewrite_release_parameters

    script = "string(name: 'TAG', defaultValue: '0.01.28.02', description: 'Docker image tag to deploy')\nstring(name: 'BRANCH', defaultValue: 'release/0.01.28', description: 'branch')\n"
    updated, previous = rewrite_release_parameters(script, "0.01.28.03", "release/0.01.28")
    assert previous == "0.01.28.02"
    assert "defaultValue: '0.01.28.03'" in updated
    assert "defaultValue: 'release/0.01.28'" in updated


def test_at7_full_release_script_check():
    r = rt()
    r.world.vm.script_bodies["azure-release.sh"] = "echo hardcoded 0.01.28\n"
    data = r.start_prompt("Run the production release for 0.01.29", admin())
    data = r.approve(data["run"]["run_id"], admin(), plan_hash_value=data["run"]["plan"]["hash"])
    assert data["run"]["state"] == "awaiting_input"
    q = data["questions"][-1]
    assert "azure-release.sh" in q["text"]


def test_at8_rollback():
    r = rt()
    data = r.start_prompt("Rollback assessment service", admin())
    data = r.approve(data["run"]["run_id"], admin(), plan_hash_value=data["run"]["plan"]["hash"])
    assert data["run"]["state"] == "succeeded"


def test_at9_acr_cleanup_preview():
    r = rt()
    data = r.start_prompt("Delete old images in sptsbackend, keep the last 20", admin())
    assert data["run"]["plan"]["typed_target"] == "sptsbackend"
    with pytest.raises(PermissionError):
        r.approve(data["run"]["run_id"], admin(), plan_hash_value=data["run"]["plan"]["hash"], typed_name="wrong")
    data = r.approve(data["run"]["run_id"], admin(), plan_hash_value=data["run"]["plan"]["hash"], typed_name="sptsbackend")
    assert data["run"]["state"] == "succeeded"


def test_at11_cost_pdf_docx():
    r = rt()
    data = r.start_prompt("Give me a detailed cost analysis for November as a PDF", admin())
    assert data["run"]["state"] == "succeeded"
    files = r.store.find("generated_files")
    kinds = {f["kind"] for f in files}
    assert "pdf" in kinds and "docx" in kinds
    pdf = next(f for f in files if f["kind"] == "pdf")
    assert "path" not in pdf
    assert pdf["content_b64"]
    import base64
    assert base64.b64decode(pdf["content_b64"]).startswith(b"%PDF")


def test_at12_provider_detection():
    assert detect_provider("sk-ant-abc").provider == "anthropic"
    assert detect_provider("sk-proj-abc").provider == "openai"
    assert detect_provider("xai-abc").provider == "xai"
    assert detect_provider("AIzaSyDummy").provider == "gemini"
    assert detect_provider("local-key", "http://dgx:8000/v1").provider == "openai_compatible"


def test_at13_member_logs_ok_cost_refused():
    r = rt()
    logs = r.start_prompt("Show errors for sproutsbackend in the last 30 minutes", member())
    assert logs["run"]["state"] == "succeeded"
    cost = r.start_prompt("Give me a detailed cost analysis for November as a PDF", member())
    assert cost["run"]["state"] == "failed"


def test_at14_create_patch_pipelines():
    r = rt()
    data = r.start_prompt("Create patch release pipelines for Linkedin Parser and the parser consumer", admin())
    data = r.approve(data["run"]["run_id"], admin(), plan_hash_value=data["run"]["plan"]["hash"])
    created = r.store.find("pipelines_created")
    names = {c["name"] for c in created}
    assert "Patch Release/PatchRelease-LinkedinParser-Build" in names
    assert "Patch Release/PatchRelease-ParserConsumer-Build" in names


def test_at15_discovery_flags_gaps():
    jobs = [
        {"name": "PatchRelease-SproutsBackend-Build", "view": "Patch Release", "script": "IMAGE_NAME=sptsbackend\nCONTAINER_MAIN=sproutsbackend\n"},
        {"name": "Mystery-Job", "view": "production", "script": "echo hi\n"},
    ]
    draft = discover_registry(jobs)
    assert draft["needs_review"]
    assert "sptsbackend" in draft["services"]


def test_changed_plan_rejected():
    r = rt()
    data = r.start_prompt("Patch release assessment service", admin())
    with pytest.raises(PermissionError):
        r.approve(data["run"]["run_id"], admin(), plan_hash_value="sha256:dead")


def test_extract_script():
    script = 'IMAGE_NAME=assesment-service\nACR_LOGIN_SERVER=sproutsai1.azurecr.io\nCONTAINER_MAIN=assessment\nTAG=GOLD\n'
    ex = extract_from_script(script)
    assert ex["acr_repo"] == "assesment-service"
    assert "assessment" in ex["containers"]
    assert ex["has_tag_line"]
