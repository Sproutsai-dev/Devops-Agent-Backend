"""What the agent knows beyond the live snapshot: connected sources and the code and config that define the flows.

Two kinds of documents are kept in the decision store (MongoDB when connected, memory otherwise):

* ``source_snapshots``: one document per connected source (Jenkins jobs, Grafana datasources, Azure groups,
  running services, machines, the service registry), each with ``refreshed_at`` and the error when it could not
  be read. A restart starts from the last saved copy instead of from nothing.
* ``knowledge_docs``: chunks of text the planner can quote: release and deploy code, scripts, services.yaml,
  READMEs, and each registry Jenkins job's pipeline definition (config.xml read with GET only, never changed).

``retrieve(question)`` ranks chunks by the question's words (BM25) and returns a bounded slice, so the model gets
the few pieces that matter instead of every file.

Nothing here writes to Jenkins, Azure, Tailscale or a machine. Secret-looking values are redacted before saving.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

logger = logging.getLogger(__name__)

SOURCES = "source_snapshots"
DOCS = "knowledge_docs"
REFRESH_SECONDS = float(os.environ.get("KNOWLEDGE_REFRESH_SECONDS", "900"))
CHUNK_CHARS = 2400
# 0 means every Jenkins job is read. Unchanged jobs are skipped, so later refreshes are cheap.
MAX_JOB_CONFIGS = int(os.environ.get("KNOWLEDGE_MAX_JOB_CONFIGS", "0"))
# config.xml GETs at the same time, and the total time one refresh may spend on them. Jobs left over are read next time.
JOB_CONCURRENCY = max(1, int(os.environ.get("KNOWLEDGE_JOB_CONCURRENCY", "6")))
JOB_BUDGET_SECONDS = float(os.environ.get("KNOWLEDGE_JOB_BUDGET_SECONDS", "300"))
# A job whose lastBuild marker did not change is still read again after this long (a config edit does not build).
JOB_MAX_AGE_SECONDS = float(os.environ.get("KNOWLEDGE_JOB_MAX_AGE_SECONDS", "86400"))

_BACKEND = Path(__file__).resolve().parents[2]
_ROOT = _BACKEND.parent

# Files that define how releases, deploys and checks work. Paths are relative to the workspace root.
CODE_FILES = [
    "Devops-Agent-Backend/README.md",
    "Devops-Agent-Backend/config/services.yaml",
    "Devops-Agent-Backend/app/agents/release/graphs.py",
    "Devops-Agent-Backend/app/agents/operations/graphs.py",
    "Devops-Agent-Backend/app/policy/allowlist.py",
    "Devops-Agent-Backend/app/registry/discover.py",
    "Devops-Agent-Backend/app/decide/jenkins.py",
    "Devops-Agent-Backend/app/decide/gates.py",
    "Devops-Agent-Backend/app/agentic/loop.py",
    "Devops-Agent-Backend/app/agentic/selfcheck.py",
    "Devops-Agent-Backend/app/agentic/watch.py",
    "Devops-Agent-Backend/app/agentic/triggers.py",
    "Devops-Agent-Backend/app/agentic/learning.py",
    "Devops-Agent-Backend/scripts/gold_single.sh",
    "Devops-Agent-Backend/scripts/release_branch.sh",
    "Devops-Agent-Backend/scripts/azure-release.sh",
    "Devops-Agent-Backend/engine/lib/service-catalog.ts",
    "Devops-Agent-Backend/engine/lib/standards.ts",
    "Devops-Agent-Backend/engine/lib/engine/runtime.ts",
    "Devops-Agent-Backend/engine/lib/health-classify.ts",
    "Devops-Agent-Backend/engine/lib/connectors/live.ts",
    "Devops-Sub-Agent/README.md",
]
# What each file is for. The title travels with every chunk, so an answer can tell what the console really runs
# from code that only the backend's own runtime uses.
CODE_ROLES = {
    "Devops-Agent-Backend/app/agentic/loop.py": "LIVE agent loop: act, observe, re-plan for fixes, investigations and deploy watches",
    "Devops-Agent-Backend/app/agentic/selfcheck.py": "LIVE self-checks run after every change the loop makes",
    "Devops-Agent-Backend/app/agentic/watch.py": "LIVE post-deploy watch rules (when errors count as a regression)",
    "Devops-Agent-Backend/app/agentic/triggers.py": "automatic investigations of alerts and failed builds (off unless AGENT_AUTO_INVESTIGATE=on)",
    "Devops-Agent-Backend/app/agentic/learning.py": "LIVE lessons from past runs, per incident type",
    "Devops-Agent-Backend/engine/lib/engine/runtime.ts": "LIVE executor: the console plans, approves and runs every chat step here",
    "Devops-Agent-Backend/engine/lib/connectors/live.ts": "LIVE connectors: how the console calls Jenkins, ACR, Grafana and VMs",
    "Devops-Agent-Backend/app/agents/release/graphs.py": "Backend reference release engine (FastAPI Runtime); console chats do not run these plans",
    "Devops-Agent-Backend/scripts/gold_single.sh": "Script used only by the backend reference engine's single_service_release",
    "Devops-Agent-Backend/scripts/azure-release.sh": "Template of the script the full production release runs on sprouts-test-db in ~/release; the server has the real one",
    "Devops-Agent-Backend/scripts/release_branch.sh": "Template of the script the full production release runs on sprouts-test-db in ~/release; the server has the real one",
    "Devops-Agent-Backend/config/services.yaml": "Service registry: ACR repos, prod/staging/patch jobs, full_release flags",
    "Devops-Agent-Backend/app/policy/allowlist.py": "Policy: never-touch jobs, GTM exclusions, allowed Jenkins views",
}
# Functions worth their own chunk, so retrieval finds the exact code that builds a flow.
CODE_FOCUS = [
    ("Devops-Agent-Backend/engine/lib/engine/runtime.ts", "function releaseParameterSteps", "LIVE release steps: what the console runs for patch, single-service and full production releases"),
    ("Devops-Agent-Backend/engine/lib/engine/runtime.ts", "async function fullReleaseSteps", "LIVE full production release: next release number, the two release scripts, then every production pipeline with GOLD"),
    ("Devops-Agent-Backend/engine/lib/engine/runtime.ts", "const RELEASE_WORKFLOWS", "LIVE release dispatch: which workflows use the console's fixed release steps"),
    ("Devops-Agent-Backend/engine/lib/connectors/live.ts", "async function writeReleaseParameters", "LIVE jenkins.set_tag: how the console writes TAG and BRANCH on a Jenkins job"),
    ("Devops-Agent-Backend/app/agents/release/graphs.py", "def _single", "Backend reference engine single_service_release: pins the :latest digest and retags it GOLD"),
]


def _focus(text: str, marker: str) -> str:
    """The top-level function or constant that starts at marker, up to the next top-level definition."""
    at = text.find(marker)
    if at < 0:
        return ""
    start = text.rfind("\n", 0, at) + 1
    # Keep the comment lines just above it: they say why.
    head = text[:start].rstrip("\n").split("\n")
    lead = []
    while head and re.match(r"\s*(//|#|/\*|\*)", head[-1]):
        lead.insert(0, head.pop())
    end = re.search(r"\n(?=(export |async function |function |const |def |class |@)\S)", text[at + len(marker):])
    body = text[start: at + len(marker) + (end.start() if end else len(text))]
    tail = body.rstrip().split("\n")
    while tail and re.match(r"\s*(//|#|/\*|\*)", tail[-1]):
        tail.pop()
    return "\n".join(lead + tail).rstrip()[:12000]


_NEVER_READ = re.compile(r"(^|/)(\.env[^/]*|keyfile\.json|creds/|[^/]*\.pem|[^/]*secret[^/]*|[^/]*token[^/]*)$", re.I)

_SECRETS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "(redacted key)"),
    (re.compile(r"(?i)(password|passwd|token|secret|api[_-]?key|authorization|credentialsId)(\s*[:=]\s*|\s*>\s*|['\"]\s*[:,]\s*['\"])[^\s'\"<,;]{6,}"), r"\1\2(redacted)"),
    (re.compile(r"(?i)bearer\s+[a-z0-9._\-]{12,}"), "Bearer (redacted)"),
    (re.compile(r"\b(ghp|gho|github_pat)_[A-Za-z0-9_]{20,}\b"), "(redacted token)"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "(redacted key)"),
]


def redact(text: str) -> str:
    for pattern, repl in _SECRETS:
        text = pattern.sub(repl, text)
    return text


def _now() -> str:
    from app.decide.store import now_iso

    return now_iso()


def _store():
    from app.decide.store import default_store

    return default_store()


# Chunks --------------------------------------------------------------------------------------------------


def chunk(text: str, size: int = CHUNK_CHARS) -> list[str]:
    """Split on blank lines and line ends so a chunk keeps whole functions or paragraphs where it can."""
    text = text.strip()
    if len(text) <= size:
        return [text] if text else []
    parts: list[str] = []
    current = ""
    for block in re.split(r"(\n\s*\n)", text):
        if len(current) + len(block) <= size:
            current += block
            continue
        if current.strip():
            parts.append(current.strip())
        while len(block) > size:
            cut = block.rfind("\n", 0, size)
            cut = cut if cut > size // 2 else size
            parts.append(block[:cut].strip())
            block = block[cut:]
        current = block
    if current.strip():
        parts.append(current.strip())
    return [p for p in parts if p]


def _doc_id(source: str, n: int) -> str:
    return re.sub(r"[^A-Za-z0-9_.:/-]", "_", f"{source}#{n}")[:300]


def _stale_body(old: dict[str, Any]) -> dict[str, Any]:
    """Text emptied and stale_at set: Mongo's TTL index removes the chunk 7 days later."""
    return {**old, "text": "", "stale": True, "stale_at": datetime.now(timezone.utc)}


def save_chunks(source: str, kind: str, title: str, text: str, store=None, meta: Optional[dict[str, Any]] = None) -> int:
    store = store or _store()
    pieces = chunk(redact(text))
    for n, piece in enumerate(pieces):
        body = {"source": source, "kind": kind, "title": title, "part": n, "parts": len(pieces), "text": piece}
        # A source that comes back is live again, so the TTL index must not remove it.
        body.update({"stale": False, "stale_at": None})
        if meta:
            body.update(meta)
        store.put(DOCS, _doc_id(source, n), body)
    # Drop chunks left over from a longer earlier version. stale_at is set once, so the TTL clock is not reset.
    for old in store.find(DOCS, {"source": source}):
        if int(old.get("part", 0)) >= len(pieces) and not old.get("stale"):
            store.put(DOCS, old["id"], _stale_body(old))
    return len(pieces)


def mark_unseen_stale(store, prefix: str, seen: set[str]) -> int:
    """Every stored source under prefix that this refresh did not see is marked stale. Returns chunks marked."""
    marked = 0
    for old in store.find(DOCS, {}):
        source = str(old.get("source") or "")
        if not source.startswith(prefix) or source in seen or old.get("stale"):
            continue
        store.put(DOCS, old["id"], _stale_body(old))
        marked += 1
    return marked


# Sources ----------------------------------------------------------------------------------------------------


def save_source(name: str, items: list[Any], error: str = "", store=None) -> dict[str, Any]:
    """Keep the last good list: a failed read records the error but does not wipe what was there."""
    store = store or _store()
    previous = store.get(SOURCES, name) or {}
    body = {
        "source": name,
        "items": items if (items or not previous.get("items")) else previous.get("items"),
        "count": len(items) if items else len(previous.get("items") or []),
        "error": error,
        "refreshed_at": _now() if items or not error else previous.get("refreshed_at", ""),
        "checked_at": _now(),
    }
    return store.put(SOURCES, name, body)


def load_source(name: str, store=None) -> dict[str, Any]:
    return (store or _store()).get(SOURCES, name) or {}


def sources_summary(store=None) -> dict[str, Any]:
    store = store or _store()
    out = {}
    for row in store.find(SOURCES, {}):
        out[row.get("source") or row.get("id")] = {"count": row.get("count", 0), "refreshed_at": row.get("refreshed_at", ""), "error": row.get("error", "")}
    return out


def _listing(read: Callable[[], Any]) -> tuple[list[Any], str]:
    try:
        got = read()
    except Exception as exc:
        return [], type(exc).__name__
    return list(got.items or []), (got.error or "")[:200]


def _registry_text(registry) -> str:
    lines = []
    for svc in registry.services.values():
        lines.append(
            f"service {svc.name}: aliases {', '.join(svc.aliases) or '-'}; github {svc.github_repo or '-'}; acr {svc.acr_repo or '-'}; "
            f"staging build job {svc.staging_build_job or '-'}; staging deploy job {svc.staging_deploy_job or '-'}; "
            f"patch build job {svc.patch_build_job or '-'}; prod deploy jobs {', '.join(svc.prod_deploy_jobs) or '-'}; "
            f"containers {', '.join(svc.containers) or '-'}; loki container {svc.logs.container or '-'}; "
            f"in full release (GOLD) {'yes' if svc.full_release else 'no'}; confirm before deploy {'yes' if svc.confirm else 'no'}."
        )
    if registry.release_naming:
        lines.append("release naming: " + "; ".join(f"{k}: {v}" for k, v in registry.release_naming.items()))
    return "\n".join(lines)


def _machines_text(machines: list[dict[str, Any]]) -> str:
    safe = []
    for m in machines:
        row = {k: v for k, v in m.items() if not re.search(r"pem|key|password|secret|token", str(k), re.I)}
        safe.append(", ".join(f"{k}={v}" for k, v in row.items()))
    return "\n".join(safe)


def _read_code_files(roots: Iterable[str] = CODE_FILES) -> list[tuple[str, str]]:
    found = []
    extra = [p.strip() for p in os.environ.get("KNOWLEDGE_EXTRA_FILES", "").split(",") if p.strip()]
    for rel in [*roots, *extra]:
        if _NEVER_READ.search(rel):
            continue
        path = (_ROOT / rel).resolve()
        if not str(path).startswith(str(_ROOT)) or not path.is_file() or path.stat().st_size > 400_000:
            continue
        try:
            found.append((rel, path.read_text(errors="replace")))
        except OSError:
            continue
    return found


def _pipeline_summary(xml: str) -> str:
    """The useful parts of a job's config.xml: description, parameters, pipeline script or Jenkinsfile path, triggers."""
    def tags(name: str) -> list[str]:
        return [re.sub(r"\s+", " ", m).strip() for m in re.findall(rf"<{name}>([\s\S]*?)</{name}>", xml)]

    out = []
    desc = tags("description")
    if desc and desc[0]:
        out.append("Description: " + desc[0][:600])
    params = re.findall(r"<hudson\.model\.(\w+)ParameterDefinition>[\s\S]*?<name>(.*?)</name>([\s\S]*?)</hudson\.model\.\w+ParameterDefinition>", xml)
    for kind, name, body in params:
        default = re.search(r"<defaultValue>(.*?)</defaultValue>", body)
        choices = re.findall(r"<string>(.*?)</string>", body)
        out.append(f"Parameter {name} ({kind})" + (f" default {default.group(1)}" if default else "") + (f" choices {', '.join(choices[:10])}" if choices else ""))
    script_path = tags("scriptPath")
    if script_path:
        out.append("Jenkinsfile: " + script_path[0])
    remotes = tags("url")
    if remotes:
        out.append("Repository: " + ", ".join(sorted(set(remotes))[:3]))
    branches = tags("name")
    if branches:
        out.append("Branches: " + ", ".join(b for b in branches[:4] if b.startswith("*") or "/" in b))
    script = re.search(r"<script>([\s\S]*?)</script>", xml)
    if script:
        import html

        out.append("Pipeline script:\n" + html.unescape(script.group(1)).strip()[:6000])
    shell = re.findall(r"<command>([\s\S]*?)</command>", xml)
    for cmd in shell[:4]:
        import html

        out.append("Shell step:\n" + html.unescape(cmd).strip()[:2000])
    downstream = tags("projects")
    if downstream:
        out.append("Triggers downstream: " + ", ".join(downstream[:6]))
    return "\n".join(out) or "(no readable pipeline in config.xml)"


def _jenkins_config(job: str) -> str:
    """config.xml through GET only. The console never posts to config.xml from here."""
    from app.connectors.live import _basic, _jenkins_auth, _jenkins_open

    url, user, secret = _jenkins_auth()
    if not url or not secret:
        raise RuntimeError("Jenkins is not connected")
    _path, res = _jenkins_open(url, _basic(user, secret), job, "config.xml")
    if res is None or res.status_code >= 400:
        raise RuntimeError(f"config.xml not readable ({getattr(res, 'status_code', 'no answer')})")
    return res.text


def _jenkins_marker(job: str) -> str:
    """The job's last build number through GET only. A changed number means the job is read again."""
    from app.connectors.live import _basic, _jenkins_auth, _jenkins_open

    url, user, secret = _jenkins_auth()
    if not url or not secret:
        return ""
    _path, res = _jenkins_open(url, _basic(user, secret), job, "api/json?tree=lastBuild[number],lastCompletedBuild[number]")
    if res is None or res.status_code >= 400:
        return ""
    data = res.json() or {}
    last = (data.get("lastBuild") or {}).get("number")
    done = (data.get("lastCompletedBuild") or {}).get("number")
    return f"{last}/{done}" if last is not None or done is not None else "none"


def _job_order(registry, jobs: list[str]) -> list[str]:
    """Registry deploy jobs and release/GOLD jobs first, then every other job in the listing."""
    wanted: list[str] = []
    for svc in registry.services.values():
        wanted += [*svc.prod_deploy_jobs, svc.staging_deploy_job, svc.patch_build_job, svc.staging_build_job]
    wanted += [j for j in jobs if re.search(r"release|gold|promote|rollback|patch", j, re.I)]
    wanted += list(jobs)
    seen: list[str] = []
    for job in wanted:
        if job and job not in seen and (not jobs or job in jobs):
            seen.append(job)
    return seen[:MAX_JOB_CONFIGS] if MAX_JOB_CONFIGS > 0 else seen


def refresh_job_configs(
    jobs: list[str],
    store,
    reader: Callable[[str], str],
    marker: Optional[Callable[[str], str]] = None,
    concurrency: int = 0,
    budget_seconds: float = -1,
    max_age_seconds: float = -1,
) -> dict[str, int]:
    """Read config.xml for each job, skipping jobs whose stored marker is unchanged and recent. GET only.

    Reads run with bounded concurrency and stop starting new reads when the time budget runs out; the jobs left
    over keep their stored copy and are read on the next refresh. Writes happen on this thread only.
    """
    concurrency = concurrency or JOB_CONCURRENCY
    budget = JOB_BUDGET_SECONDS if budget_seconds < 0 else budget_seconds
    max_age = JOB_MAX_AGE_SECONDS if max_age_seconds < 0 else max_age_seconds
    stats = {"total": len(jobs), "read": 0, "failed": 0, "unchanged": 0, "skipped": 0, "deferred": 0}
    deadline = time.monotonic() + budget
    now = time.time()

    def work(job: str) -> tuple[str, str, str, Optional[str], str]:
        if time.monotonic() >= deadline:
            return job, "deferred", "", None, ""
        prev = store.get(DOCS, _doc_id(f"jenkins:{job}", 0)) or {}
        mark = ""
        if marker is not None:
            try:
                mark = marker(job) or ""
            except Exception:
                mark = ""
        fresh = now - float(prev.get("fetched_at") or 0) < max_age
        if prev and not prev.get("stale") and prev.get("read_ok") and fresh and prev.get("marker", "") == mark:
            return job, "skipped", mark, None, ""
        try:
            summary = _pipeline_summary(reader(job))
        except Exception as exc:
            return job, "failed", mark, None, type(exc).__name__
        return job, "read", mark, summary, ""

    pool = ThreadPoolExecutor(max_workers=max(1, concurrency), thread_name_prefix="knowledge-jenkins")
    futures = [pool.submit(work, job) for job in jobs]
    try:
        for fut in as_completed(futures, timeout=max(0.0, deadline - time.monotonic()) + 1.0):
            try:
                job, state, mark, summary, error = fut.result()
            except Exception:
                stats["failed"] += 1
                continue
            source = f"jenkins:{job}"
            if state in {"skipped", "deferred"}:
                stats[state] += 1
                continue
            stamp = {"marker": mark, "fetched_at": time.time()}
            if state == "failed":
                stats["failed"] += 1
                prev = store.get(DOCS, _doc_id(source, 0)) or {}
                if prev.get("read_ok") and not prev.get("stale"):
                    continue  # keep the last good pipeline text
                text = f"Jenkins job {job}\nconfig.xml could not be read ({error})"
                save_chunks(source, "jenkins_pipeline", f"Jenkins job {job}", text, store, {**stamp, "read_ok": False, "hash": ""})
                continue
            stats["read"] += 1
            text = f"Jenkins job {job}\n{summary}"
            digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
            prev = store.get(DOCS, _doc_id(source, 0)) or {}
            if prev and not prev.get("stale") and prev.get("hash") == digest:
                # Same pipeline: only the marker and time move, nothing is chunked again.
                stats["unchanged"] += 1
                store.put(DOCS, prev["id"], {**prev, **stamp, "read_ok": True})
                continue
            save_chunks(source, "jenkins_pipeline", f"Jenkins job {job}", text, store, {**stamp, "read_ok": True, "hash": digest})
    except FutureTimeout:
        pass
    finally:
        done = sum(stats[k] for k in ("read", "failed", "skipped", "deferred"))
        stats["deferred"] += max(0, len(jobs) - done)
        pool.shutdown(wait=False, cancel_futures=True)
    return stats


def refresh(
    providers=None,
    registry=None,
    store=None,
    read_jenkins: Optional[Callable[[str], str]] = None,
    read_marker: Optional[Callable[[str], str]] = None,
) -> dict[str, Any]:
    """Read every connected source and the flow code, and save them. Returns counts per source.

    Sources of a kind that this refresh did not see (a deleted Jenkins job, a removed code file) are marked stale,
    so retrieval stops quoting them and Mongo removes them after 7 days.
    """
    from app.decide.providers import get_providers
    from app.registry.schema import load_registry

    providers = providers or get_providers()
    registry = registry or load_registry()
    store = store or _store()
    counts: dict[str, Any] = {}

    for name, read in (
        ("jenkins_jobs", providers.jobs),
        ("grafana_datasources", providers.grafana),
        ("azure_groups", providers.groups),
        ("running_services", providers.services),
        ("machines", providers.fleet),
    ):
        items, error = _listing(read)
        save_source(name, items, error, store)
        counts[name] = len(items) if items else f"error: {error}" if error else 0

    # AWS: global services once, regional ones in every enabled region; one document per kind, each item with its region.
    try:
        from app.connectors.aws_scan import cached_scan, items as aws_items

        aws_body = cached_scan(max_age=0)
    except Exception as exc:
        aws_body, counts["aws"] = None, f"error: {type(exc).__name__}"
    if aws_body:
        for call in sorted((aws_body.get("results") or {}).keys()):
            found = aws_items(aws_body, call)
            name = "aws_" + call.replace(".", "_")
            denied = [r for r, a in aws_body["results"][call].items() if a.get("status") == "denied"]
            save_source(name, found, f"access denied in {len(denied)} region(s)" if denied and not found else "", store)
            counts[name] = len(found)
        save_source("aws_matrix", aws_body.get("matrix") or [], aws_body.get("region_error") or "", store)

    try:
        from app.decide.snapshot import console_inventory

        console = console_inventory(wait=True) or {}
    except Exception:
        console = {}
    save_source("console_fleet", list(console.get("machines") or []), "" if console else "console did not answer", store)
    counts["console_fleet"] = len(console.get("machines") or [])

    save_source("service_registry", [{"name": s.name, "jobs": s.prod_deploy_jobs, "full_release": s.full_release} for s in registry.services.values()], "", store)
    counts["registry_chunks"] = save_chunks("config:service_registry", "config", "Service registry (services.yaml)", _registry_text(registry), store)
    config_seen = {"config:service_registry"}
    machines, fleet_error = _listing(providers.fleet)
    if machines:
        save_chunks("config:machines", "config", "Machines (machines.json, keys removed)", _machines_text(machines), store)
    if machines or fleet_error:
        # A fleet that could not be read keeps its last machine list.
        config_seen.add("config:machines")

    code_chunks = 0
    code_seen: set[str] = set()
    files = _read_code_files()
    for rel, text in files:
        role = CODE_ROLES.get(rel)
        code_seen.add(f"code:{rel}")
        code_chunks += save_chunks(f"code:{rel}", "code", f"{rel} ({role})" if role else rel, text, store)
    texts = dict(files)
    for rel, marker, title in CODE_FOCUS:
        body = _focus(texts.get(rel, ""), marker)
        if body:
            code_seen.add(f"focus:{rel}#{marker.split()[-1]}")
            code_chunks += save_chunks(f"focus:{rel}#{marker.split()[-1]}", "code", f"{title} [{rel}]", body, store)
    counts["code_chunks"] = code_chunks

    # Pipeline definitions for every job: registry deploy jobs and release/GOLD jobs first. Unchanged jobs are skipped.
    jobs, jobs_error = _listing(providers.jobs)
    order = _job_order(registry, jobs)
    reader = read_jenkins or _jenkins_config
    marker = read_marker if read_marker is not None else (None if read_jenkins else _jenkins_marker)
    stats = refresh_job_configs(order, store, reader, marker)
    counts["jenkins_pipelines"] = f"{stats['read'] + stats['skipped']} of {stats['total']}"
    counts["jenkins_pipeline_stats"] = stats

    # Stale marking. Jenkins is judged only when its job list was read; otherwise nothing is known to be gone.
    stale = mark_unseen_stale(store, "code:", code_seen) + mark_unseen_stale(store, "focus:", code_seen)
    stale += mark_unseen_stale(store, "config:", config_seen)
    if jobs and not jobs_error:
        stale += mark_unseen_stale(store, "jenkins:", {f"jenkins:{job}" for job in jobs})
    counts["stale_chunks"] = stale
    save_source("knowledge_refresh", [counts], "", store)
    _INDEX.clear()
    return counts


# Retrieval ----------------------------------------------------------------------------------------------------

_WORD = re.compile(r"[a-z0-9]+")
_STOP = set("the a an and or of to in on for is are was were be it this that with as at by from how what why when which who do does did can i we you me my our your please explain tell show about flow".split())
_INDEX: dict[str, Any] = {}
_index_lock = threading.Lock()


def _stem(w: str) -> str:
    """Light suffix stripping, the same for questions and chunks: deploys, deployed, deploying -> deploy."""
    if len(w) > 5 and w.endswith("ing"):
        w = w[:-3]
    elif len(w) > 4 and (w.endswith("ied") or w.endswith("ies")):
        w = w[:-3] + "y"
    elif len(w) > 4 and w.endswith("ed"):
        w = w[:-2]
    elif len(w) > 4 and re.search(r"(ss|x|z|ch|sh)es$", w):
        w = w[:-2]
    elif len(w) > 3 and w.endswith("s") and not re.search(r"(ss|us|is)$", w):
        w = w[:-1]
    # running -> runn -> run, stopped -> stopp -> stop
    if len(w) > 3 and w[-1] == w[-2] and w[-1] not in "lsz" and not w[-1].isdigit():
        w = w[:-1]
    # release, releases, released, releasing all end as releas
    if len(w) > 4 and w.endswith("e"):
        w = w[:-1]
    return w


def _tokens(text: str) -> list[str]:
    out = []
    for w in _WORD.findall((text or "").lower()):
        if w in _STOP or len(w) < 2:
            continue
        out.append(_stem(w))
    return out


# Words people use for the same DevOps thing. A question's words are widened with their group at a lower weight.
_SYNONYM_GROUPS = [
    "hotfix patch hotpatch",
    "release deploy deployment rollout ship promote",
    "rollback revert",
    "k8s kubernetes kube kubectl",
    "vm vms server machine host instance",
    "logs log errors error exception traceback",
    "cert certificate certs tls ssl https certbot letsencrypt",
    "dns route53 domain subdomain",
    "cron crontab schedule scheduled",
    "image container docker acr",
    "prod production",
    "stg staging stage",
    "db database mongo mongodb",
    "gpu cuda nvidia dcgm",
    "memory mem ram oom",
    "restart reboot bounce",
    "pipeline jenkinsfile",
    "nginx proxy vhost",
    "slow latency",
    "down outage unreachable",
    "email mail ses smtp",
    "s3 bucket",
    "cost spend billing",
]
SYNONYM_WEIGHT = 0.6


def _synonym_map() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for line in _SYNONYM_GROUPS:
        group = {_stem(w) for w in line.split()}
        for w in group:
            out.setdefault(w, set()).update(group)
    return out


_SYNONYMS = _synonym_map()


def expand_query(question: str) -> dict[str, float]:
    """Question tokens at weight 1, their synonyms at SYNONYM_WEIGHT."""
    weights: dict[str, float] = {}
    for w in _tokens(question):
        weights[w] = 1.0
    for w in list(weights):
        for alt in _SYNONYMS.get(w, ()):
            if alt not in weights:
                weights[alt] = SYNONYM_WEIGHT
    return weights


def _index(store) -> dict[str, Any]:
    with _index_lock:
        if _INDEX.get("at", 0) > time.time() - 120:
            return _INDEX
        # Stale chunks (removed sources, leftover parts) are never quoted.
        docs = [d for d in store.find(DOCS, {}) if d.get("text") and not d.get("stale")]
        df: dict[str, int] = {}
        toks = []
        for d in docs:
            t = _tokens(d.get("title", "") + " " + d["text"])
            toks.append(t)
            for w in set(t):
                df[w] = df.get(w, 0) + 1
        avg = (sum(len(t) for t in toks) / len(toks)) if toks else 1.0
        _INDEX.update({"at": time.time(), "docs": docs, "toks": toks, "df": df, "avg": avg})
        return _INDEX


def retrieve(question: str, budget_chars: int = 18000, k: int = 10, store=None) -> list[dict[str, Any]]:
    """The chunks most related to the question (BM25), within a character budget."""
    store = store or _store()
    idx = _index(store)
    docs, toks, df, avg = idx.get("docs") or [], idx.get("toks") or [], idx.get("df") or {}, idx.get("avg") or 1.0
    weights = expand_query(question)
    query = set(weights)
    original = {w for w, v in weights.items() if v >= 1.0}
    if not docs or not query:
        return []
    n = len(docs)
    scored = []
    for d, t in zip(docs, toks):
        if not t:
            continue
        tf: dict[str, int] = {}
        for w in t:
            if w in query:
                tf[w] = tf.get(w, 0) + 1
        if not tf:
            continue
        score = 0.0
        for w, f in tf.items():
            idf = math.log(1 + (n - df[w] + 0.5) / (df[w] + 0.5))
            score += weights[w] * idf * f * 2.2 / (f + 1.2 * (0.25 + 0.75 * len(t) / avg))
        title = set(_tokens(d.get("title") or ""))
        score *= 1.0 + 0.3 * sum(1 for w in original if w in title)
        scored.append((score, d))
    scored.sort(key=lambda x: -x[0])
    out, used = [], 0
    for score, d in scored[: k * 2]:
        if len(out) >= k or used + len(d["text"]) > budget_chars:
            continue
        out.append({"source": d.get("source"), "title": d.get("title"), "part": d.get("part"), "score": round(score, 2), "text": d["text"]})
        used += len(d["text"])
    return out


def excerpt_prompt(chunks: list[dict[str, Any]]) -> str:
    if not chunks:
        return "(no stored code, config or pipeline text matched this question)"
    return "\n\n".join(f"[{c['source']} part {int(c.get('part') or 0) + 1}] {c['title']}\n{c['text']}" for c in chunks)


# Background refresher -----------------------------------------------------------------------------------------

_started = False


def start_refresher(every: float = REFRESH_SECONDS) -> None:
    """Refresh at start and then every 15 minutes. A failed refresh keeps the last saved copy."""
    global _started
    if _started:
        return
    _started = True

    def loop() -> None:
        while True:
            try:
                counts = refresh()
                logger.info("knowledge refreshed %s", counts)
            except Exception as exc:  # pragma: no cover - depends on live systems
                logger.warning("knowledge refresh failed error=%s", type(exc).__name__)
            time.sleep(max(60.0, every))

    threading.Thread(target=loop, daemon=True, name="knowledge-refresh").start()


__all__ = ["refresh", "refresh_job_configs", "mark_unseen_stale", "expand_query", "retrieve", "excerpt_prompt", "save_source", "load_source", "sources_summary", "start_refresher", "redact", "chunk"]
