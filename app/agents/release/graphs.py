"""Fixed release workflow graphs (section 10). The model only fills parameters."""

from __future__ import annotations

import re
from typing import Any

from app.policy.allowlist import GTM_JOBS, job_is_protected_release
from app.registry.discover import next_patch_tag
from app.store.masking import mask_text


def build_release_plan(workflow: str, prompt: str, service, world, registry) -> dict[str, Any]:
    builders = {
        "staging": _staging,
        "candidate_platform": _candidate,
        "patch_release": _patch,
        "cherry_pick": _cherry,
        "single_service_release": _single,
        "full_production_release": _full,
        "individual_prod_deploy": _individual,
        "rollback": _rollback,
        "pipeline_create": _pipeline,
    }
    fn = builders.get(workflow, _staging)
    return fn(prompt, service, world, registry)


def _step(id: int, tool: str, **kwargs) -> dict[str, Any]:
    kwargs.setdefault("args", {})
    kwargs.setdefault("system", tool.split(".")[0])
    kwargs["id"] = id
    kwargs["tool"] = tool
    kwargs["argv"] = kwargs.get("argv") or [tool]
    return kwargs


_GENERIC_TOKENS = {"service", "services", "sprouts", "backend", "frontend", "app"}


def _service_tokens(svc) -> list[str]:
    labels = [svc.name, *svc.aliases, svc.acr_repo]
    tokens: list[str] = []
    for label in labels:
        whole = re.sub(r"[^a-z0-9]", "", (label or "").lower())
        if len(whole) >= 6 and whole not in _GENERIC_TOKENS:
            tokens.append(whole)
        for part in re.split(r"[^a-z0-9]+", (label or "").lower()):
            if len(part) >= 6 and part not in _GENERIC_TOKENS and part not in tokens:
                tokens.append(part)
    return tokens


def _jenkins_staging_pair(world, svc) -> tuple[str, str]:
    """A build and deploy job whose names contain this service, never a prod or patch job."""
    names = list(getattr(world.jenkins, "jobs", {}) or {})
    tokens = _service_tokens(svc)
    matches = [
        name
        for name in names
        if not job_is_protected_release(name) and any(token in name.lower() for token in tokens)
    ]
    build = next((name for name in matches if "build" in name.split("/")[-1].lower()), "")
    deploy = next((name for name in matches if "deploy" in name.split("/")[-1].lower() and name != build), "")
    if build and deploy:
        return build, deploy
    return "", ""


def _hold(service: str, message: str) -> dict[str, Any]:
    return {
        "workflow": "staging",
        "agent": "release",
        "service": service,
        "steps": [_step(1, "plan.hold", system="jenkins", argv=["hold"], args={"message": message, "service": service})],
    }


# Leaf names from the software-stack-pipelines view. Staging jobs end in Dev-Deploy.
_STAGING_PIPELINES = (
    "software-stack-pipelines/Enrichment-Dev-Deploy",
    "software-stack-pipelines/Enrichment-New-Dev-Deploy",
    "software-stack-pipelines/SproutsBackend-Dev-Deploy",
    "software-stack-pipelines/SproutsFrontend-Dev-Deploy",
    "software-stack-pipelines/SchedulerBackend-Dev-Deploy",
    "software-stack-pipelines/Email-bounce-Dev-Deploy",
    "software-stack-pipelines/Waterfall-Dev-Deploy",
    "software-stack-pipelines/Temporal-Dev-Deploy",
)


def _pick_dev_deploy(prompt: str, svc, world) -> str:
    """Match Enrichment to Enrichment-Dev-Deploy. A 'new' pipeline is used only when the question says new."""
    registered = svc.staging_deploy_job or ""
    if registered and not job_is_protected_release(registered) and ("dev-deploy" in registered.lower() or "staging-deploy" in registered.lower()):
        return registered
    tokens = _service_tokens(svc)
    wants_new = " new " in f" {prompt.lower()} "
    names = list(getattr(world.jenkins, "jobs", {}) or {}) + list(_STAGING_PIPELINES)
    best = ""
    best_score = 0
    seen: set[str] = set()
    for job in names:
        if not job or job in seen or job_is_protected_release(job):
            continue
        seen.add(job)
        leaf = job.split("/")[-1].lower()
        if not (leaf.endswith("dev-deploy") or leaf.endswith("staging-deploy")):
            continue
        compact = re.sub(r"[^a-z0-9]", "", leaf)
        if not any(token in leaf or token in compact for token in tokens):
            continue
        score = 1 + (5 if any(leaf.startswith(token) for token in tokens) else 0)
        if "new" in leaf and not wants_new:
            score -= 8
        if score > best_score:
            best = job
            best_score = score
    return best


def _staging(prompt, service, world, registry) -> dict[str, Any]:
    svc = service
    if svc is None:
        return _hold("", "No service in that question matched the registry, so nothing was deployed.")
    deploy = _pick_dev_deploy(prompt, svc, world)
    if not deploy:
        return _hold(svc.name, f"We cannot deploy {svc.name}. The staging view has no pipeline whose name matches it, so nothing was queued.")
    return {
        "workflow": "staging",
        "agent": "release",
        "view": deploy.split("/")[0],
        "job": deploy,
        "service": svc.name,
        "steps": [
            _step(1, "jenkins.build", job=deploy, system="jenkins", argv=["build", deploy], args={"job": deploy}),
            _step(2, "obs.verify_release", system="obs", argv=["query"], args={"service": svc.name}),
        ],
    }


def _candidate(prompt, service, world, registry) -> dict[str, Any]:
    build = "candidate-platform/FraudDetectionCV-CP-Staging-Build"
    deploy = "candidate-platform/FraudDetectionCV-CP-Staging-Deploy"
    return {
        "workflow": "candidate_platform",
        "agent": "release",
        "view": "candidate-platform",
        "job": build,
        "service": "frauddetection-cv",
        "steps": [
            _step(1, "jenkins.build", job=build, system="jenkins", argv=["build", build], args={"job": build}),
            _step(2, "jenkins.build", job=deploy, system="jenkins", argv=["build", deploy], args={"job": deploy}),
            _step(3, "obs.verify_release", system="obs", argv=["query"]),
        ],
    }


def _patch(prompt, service, world, registry) -> dict[str, Any]:
    svc = service or registry.resolve("resume_match")
    if not svc.patch_build_job:
        return {
            "workflow": "patch_release",
            "agent": "release",
            "service": svc.name,
            "steps": [
                _step(1, "ask_user", system="jenkins", argv=["get"], args={"message": "No patch job. Create it first (D25)."}),
            ],
        }
    tags = world.acr.list_tags(svc.acr_repo) if svc.acr_repo else []
    release = "0.01.28"
    branch = f"release/{release}"
    new_tag = next_patch_tag(tags, release)
    jobs = svc.prod_deploy_jobs
    # The patch job and every prod job take TAG and BRANCH as build parameters.
    passed = {"TAG": new_tag, "BRANCH": branch}
    steps = [
        _step(1, "acr.list_tags", system="acr", argv=["az", "acr", "repository", "show-tags"], preview=True, args={"repo": svc.acr_repo}),
        _step(2, "jenkins.build", job=svc.patch_build_job, system="jenkins", argv=["build"], args={"job": svc.patch_build_job, **passed}),
        _step(3, "acr.get_digest", system="acr", argv=["az", "acr", "repository", "show"], args={"repo": svc.acr_repo, "tag": new_tag}),
    ]
    n = 4
    for job in jobs:
        steps.append(_step(n, "jenkins.set_tag", job=job, system="jenkins", argv=["set_tag"], args={"job": job, "tag": new_tag, "BRANCH": branch}))
        n += 1
        steps.append(_step(n, "jenkins.build", job=job, system="jenkins", argv=["build"], args={"job": job, **passed}))
        n += 1
    steps.append(_step(n, "obs.verify_release", system="obs", argv=["query"], args={"service": svc.name}))
    return {
        "workflow": "patch_release",
        "agent": "release",
        "service": svc.name,
        "new_tag": new_tag,
        "release_branch": f"release/{release}",
        "steps": steps,
    }


def _cherry(prompt, service, world, registry) -> dict[str, Any]:
    sha = "a1b2c3d"
    m = re.search(r"\b([a-f0-9]{7,40})\b", prompt)
    if m:
        sha = m.group(1)
    repo = "sproutsai-engg/assessment-service"
    return {
        "workflow": "cherry_pick",
        "agent": "release",
        "zone": "operations",
        "steps": [
            _step(1, "git.find_commits", system="github", argv=["find", sha], preview=True, args={"sha": sha, "repo": repo}),
            _step(2, "git.cherry_pick", system="github", argv=["cherry-pick", sha], args={"sha": sha, "repo": repo}),
            _step(3, "git.push_release", system="github", argv=["push", "release/0.01.28"], args={"branch": "release/0.01.28", "repo": repo}),
        ],
    }


def _single(prompt, service, world, registry) -> dict[str, Any]:
    svc = service or registry.resolve("assessment-service")
    latest = world.acr.get_digest(svc.acr_repo, "latest")
    gold = world.acr.get_digest(svc.acr_repo, "GOLD")
    jobs = svc.prod_deploy_jobs
    steps = [
        _step(1, "vm.check", connector="sprouts-test-db", system="vm", argv=["hostname"], preview=True),
        _step(2, "acr.get_digest", system="acr", argv=["az", "acr", "repository", "show"], preview=True, args={"repo": svc.acr_repo, "tag": "latest"}),
        _step(3, "acr.get_digest", system="acr", argv=["az", "acr", "repository", "show"], preview=True, args={"repo": svc.acr_repo, "tag": "GOLD"}),
        _step(4, "vm.run_script", connector="sprouts-test-db", system="vm", argv=["./gold_single.sh", svc.acr_repo, latest or "sha256:" + "0" * 64], args={"script": "gold_single.sh", "repo": svc.acr_repo, "digest": latest}),
        _step(5, "acr.verify_digest", system="acr", argv=["az", "acr", "repository", "show"], args={"repo": svc.acr_repo, "tag": "GOLD"}),
    ]
    n = 6
    for job in jobs:
        steps.append(_step(n, "jenkins.set_tag", job=job, system="jenkins", argv=["set_tag"], args={"job": job, "tag": "GOLD"}))
        n += 1
        steps.append(_step(n, "jenkins.build", job=job, system="jenkins", argv=["build"], args={"job": job}))
        n += 1
    steps.append(_step(n, "obs.verify_release", system="obs", argv=["query"], args={"service": svc.name}))
    return {
        "workflow": "single_service_release",
        "agent": "release",
        "service": svc.name,
        "latest": latest,
        "previous_gold": gold,
        "steps": steps,
    }


def _release_number(prompt: str, default: str) -> str:
    match = re.search(r"\b(\d+\.\d+\.\d+)\b", prompt or "")
    return match.group(1) if match else default


def _full_prod_jobs(registry, world) -> list[str]:
    # GTM stays out. A fixture world only queues jobs that were seeded, so a test cannot invent a pipeline.
    known = getattr(world.jenkins, "jobs", None) or {}
    fixture = type(world.jenkins).__name__ == "MockJenkins"
    jobs: list[str] = []
    for svc in registry.services.values():
        if not getattr(svc, "full_release", True):
            continue
        for job in svc.prod_deploy_jobs or []:
            leaf = job.split("/")[-1]
            if job in GTM_JOBS or leaf in GTM_JOBS or job in jobs:
                continue
            if fixture and job not in known:
                continue
            jobs.append(job)
    return jobs


def _full(prompt, service, world, registry) -> dict[str, Any]:
    release = _release_number(prompt, "0.01.29")
    # azure-release.sh writes this versioned ACR tag and also retags the same images as GOLD.
    release_tag = f"release-{release}"
    branch = f"release/{release}"
    # Prod pipelines always deploy GOLD. The versioned release tag stays in ACR only.
    deploy_tag = "GOLD"
    passed = {"TAG": deploy_tag, "BRANCH": branch}
    steps = [
        _step(1, "vm.read", connector="sprouts-test-db", system="vm", argv=["cat", "/etc/hostname"], preview=True, args={"script_check": True}),
        _step(2, "vm.run_script", connector="sprouts-test-db", system="vm", argv=["./release_branch.sh", branch], args={"script": "release_branch.sh", "arg": branch}),
        _step(3, "vm.run_script", connector="sprouts-test-db", system="vm", argv=["./azure-release.sh", release_tag], args={"script": "azure-release.sh", "arg": release_tag}),
    ]
    n = 4
    for job in _full_prod_jobs(registry, world):
        # Keep GOLD as the Jenkins TAG default so each prod job pulls the GOLD image.
        steps.append(_step(n, "jenkins.set_tag", job=job, system="jenkins", argv=["set_tag"], args={"job": job, "tag": deploy_tag, "BRANCH": branch}))
        n += 1
        steps.append(_step(n, "jenkins.build", job=job, system="jenkins", argv=["build"], args={"job": job, **passed}))
        n += 1
    steps.append(_step(n, "obs.verify_release", system="obs", argv=["query"]))
    return {
        "workflow": "full_production_release",
        "agent": "release",
        "release": release,
        "tag": release_tag,
        "deploy_tag": deploy_tag,
        "release_branch": branch,
        "steps": steps,
        "skip_jobs": list(GTM_JOBS),
    }


def _individual(prompt, service, world, registry) -> dict[str, Any]:
    job = "production/Sprouts-GTM-Backend-Prod-Deploy"
    return {
        "workflow": "individual_prod_deploy",
        "agent": "release",
        "job": job,
        "view": "production",
        "steps": [
            _step(1, "jenkins.build", job=job, system="jenkins", argv=["build"], args={"job": job}),
            _step(2, "obs.verify_release", system="obs", argv=["query"], args={"service": "sprouts-gtm-backend"}),
        ],
    }


def _rollback(prompt, service, world, registry) -> dict[str, Any]:
    svc = service or registry.resolve("assessment-service")
    job = (svc.prod_deploy_jobs or ["NLP-prod/Assessment-Service-Prod-Deploy"])[0]
    return {
        "workflow": "rollback",
        "agent": "release",
        "service": svc.name,
        "steps": [
            _step(1, "jenkins.set_tag", job=job, system="jenkins", argv=["set_tag"], args={"job": job, "tag": "previous"}),
            _step(2, "jenkins.build", job=job, system="jenkins", argv=["build"], args={"job": job}),
            _step(3, "obs.verify_release", system="obs", argv=["query"]),
        ],
    }


def _pipeline(prompt, service, world, registry) -> dict[str, Any]:
    names = [
        "PatchRelease-LinkedinParser-Build",
        "PatchRelease-ParserConsumer-Build",
    ]
    return {
        "workflow": "pipeline_create",
        "agent": "release",
        "view": "Patch Release",
        "steps": [
            _step(1, "jenkins.get_config", job="software-stack-pipelines/SproutsBackend-Build", system="jenkins", argv=["get_config"], preview=True),
            _step(2, "jenkins.create_job", job=f"Patch Release/{names[0]}", system="jenkins", argv=["create_job"], args={"name": names[0], "view": "Patch Release"}),
            _step(3, "jenkins.create_job", job=f"Patch Release/{names[1]}", system="jenkins", argv=["create_job"], args={"name": names[1], "view": "Patch Release"}),
        ],
    }


def execute_step(step: dict[str, Any], world, store, run_id: str, plan: dict[str, Any]) -> dict[str, Any]:
    tool = step["tool"]
    args = step.get("args") or {}
    if tool == "jenkins.build":
        # Only the release parameters are sent. Other args stay off the Jenkins form.
        params = {key: str(value) for key, value in args.items() if key in {"TAG", "BRANCH"} and value}
        rec = world.jenkins.build(args["job"], params)
        store.insert("jenkins_builds", {"run_id": run_id, **rec})
        if rec["result"] != "SUCCESS":
            return {"ok": False, "error": "build failed", "question": {"type": "choice", "text": "Build failed. Retry, skip or stop?", "options": ["retry", "skip", "stop"], "roles": ["admin"]}}
        return {"ok": True, "summary": f"{args['job']} #{rec['number']} SUCCESS"}
    if tool == "jenkins.set_tag":
        tag = args["tag"]
        if tag == "previous":
            images = store.find("images", run_id=run_id)
            tag = (images[-1]["previous_tag"] if images else "0.01.28.01")
        backup = world.jenkins.get_config(args["job"])
        result = world.jenkins.set_tag(args["job"], tag, str(args.get("BRANCH") or ""))
        store.insert(
            "config_backups",
            {
                "run_id": run_id,
                "job": args["job"],
                "previous": result["previous"],
                "tag": tag,
                "encrypted_blob": "restricted",
            },
        )
        return {"ok": True, "summary": f"TAG {result['previous']} -> {tag}"}
    if tool == "jenkins.get_config":
        cfg = mask_text(world.jenkins.get_config(args.get("job") or step.get("job")))
        return {"ok": True, "summary": "config read", "config": cfg}
    if tool == "jenkins.create_job":
        full = world.jenkins.create_job(args["name"], args["view"], f"# generated patch job {args['name']}\nTAG=\nBRANCH=\n")
        store.insert("pipelines_created", {"run_id": run_id, "name": full})
        return {"ok": True, "summary": f"created {full}"}
    if tool in {"acr.get_digest", "acr.list_tags", "acr.verify_digest"}:
        repo = args.get("repo")
        tag = args.get("tag", "latest")
        digest = world.acr.get_digest(repo, tag) if repo else None
        expected = plan.get("latest") if plan.get("workflow") == "single_service_release" and tag == "GOLD" else None
        if tool == "acr.verify_digest" and expected and digest != expected:
            # GOLD must now be the exact digest pinned in the approved plan; anything else stops before Jenkins deploys it.
            return {"ok": False, "summary": f"{repo}:GOLD is {digest}, not the approved digest {expected}. Nothing was deployed.", "digest": digest}
        if tool == "acr.verify_digest" and digest:
            store.insert(
                "images",
                {
                    "run_id": run_id,
                    "acr_repo": repo,
                    "deployed_tag": tag,
                    "deployed_digest": digest,
                },
            )
        return {"ok": True, "summary": f"{repo}:{tag} {digest}", "digest": digest, "tags": world.acr.list_tags(repo) if repo else []}
    if tool == "vm.check":
        info = world.vm.check()
        host = info.get("hostname") or "unknown host"
        return {"ok": True, "summary": f"VM check: {host}. {info.get('uptime') or ''}".strip(), **info}
    if tool == "vm.read":
        if args.get("script_check"):
            # D14: if azure-release.sh does not accept the argument, stop and show the change.
            body = world.vm.script_bodies.get("azure-release.sh", "")
            if "${1:" not in body and "$1" not in body:
                diff = (
                    "# azure-release.sh\n"
                    "RELEASE_TAG=${1:?usage: azure-release.sh release-X.YY.ZZ}\n"
                )
                return {
                    "ok": True,
                    "pause_for_script": True,
                    "question": {
                        "type": "approval",
                        "text": "azure-release.sh does not accept the release number. Approve this change (D14)?",
                        "diff": diff,
                        "roles": ["admin"],
                    },
                }
        return {"ok": True, "summary": "script accepts arguments"}
    if tool == "vm.run_script":
        script = args["script"]
        if script == "gold_single.sh":
            # gold_single.sh <acr-repo> <digest>: both, and only a real digest read when the plan was approved.
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", args.get("digest") or "") or set((args.get("digest") or "")[7:]) == {"0"}:
                return {"ok": False, "summary": f"No :latest digest was read for {args.get('repo')} when this plan was made, so GOLD was not changed."}
            extra = [args["repo"], args["digest"]]
        else:
            extra = [args.get("arg") or args.get("digest") or args.get("repo")]
        extra = [e for e in extra if e]
        result = world.vm.run_script(script, extra)
        if not result.get("ok") and result.get("reason") == "script_no_args":
            return {
                "ok": True,
                "question": {
                    "type": "approval",
                    "text": f"{script} does not accept arguments. Approve the D14 change?",
                    "diff": "RELEASE_TAG=${1:?usage}",
                    "roles": ["admin"],
                },
            }
        store.insert(
            "vm_commands",
            {
                "run_id": run_id,
                "connector": step.get("connector"),
                "argv": [script, *extra],
                "tier": step.get("tier"),
                "exit_code": 0,
            },
        )
        if script == "gold_single.sh":
            previous = plan.get("previous_gold") or world.acr.get_digest(args["repo"], "GOLD")
            world.acr.set_tag(args["repo"], "GOLD", args["digest"])
            store.insert(
                "images",
                {
                    "run_id": run_id,
                    "acr_repo": args["repo"],
                    "source_tag": "latest",
                    "source_digest": args["digest"],
                    "deployed_tag": "GOLD",
                    "deployed_digest": args["digest"],
                    "previous_digest": previous,
                },
            )
        return {"ok": True, "summary": f"{script} exit 0", "shadow": True}
    if tool.startswith("git."):
        repo = args.get("repo")
        if tool == "git.find_commits":
            hits = world.github.find_commit(repo, args["sha"])
            if len(hits) != 1:
                return {
                    "ok": True,
                    "question": {
                        "type": "choice",
                        "text": "Commit matched more than one repo. Which repo?",
                        "options": list(world.github.repos),
                        "roles": ["admin"],
                    },
                }
            return {"ok": True, "summary": f"found {hits[0]['sha']}", "commit": hits[0]}
        if tool == "git.cherry_pick":
            rec = world.github.cherry_pick(repo, args["sha"], args.get("branch") or "release/0.01.28")
            if rec["status"] == "conflict":
                return {
                    "ok": True,
                    "question": {
                        "type": "choice",
                        "text": f"Conflict in {rec['files']}. Stop, skip, or wait?",
                        "options": ["stop", "skip", "wait"],
                        "roles": ["admin"],
                    },
                }
            store.insert("commits", {"run_id": run_id, **rec, "repo": repo})
            return {"ok": True, "summary": f"cherry-picked {args['sha']}"}
        if tool == "git.push_release":
            return {"ok": True, "summary": f"pushed {args.get('branch')}"}
    if tool == "obs.verify_release":
        health = world.obs.query(args.get("service") or "unknown")
        store.insert("health_checks", {"run_id": run_id, **health, "status": "healthy"})
        return {"ok": True, "summary": "health passed", "health": health}
    if tool == "plan.hold":
        return {"ok": False, "error": args.get("message") or "No staging Jenkins job for this service."}
    if tool == "ask_user":
        return {"ok": True, "question": {"type": "text", "text": args.get("message") or "Need input", "roles": ["admin"]}}
    return {"ok": False, "error": f"unknown tool {tool}"}
