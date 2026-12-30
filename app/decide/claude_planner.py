"""Claude plans a question from the snapshot and the tool catalogue; code checks every part of the plan.

Claude returns an intent, steps with args, and for every target the snapshot id it relies on, a
confidence and a reason (or a choice question when the question is truly ambiguous, or a short reply).
Code then checks: every cited id exists in the snapshot, every machine/service/job arg is one of them,
the tools fit the intent, commands pass the shell tiers, never-touch jobs are refused, and a write needs
the person's own write verb. A plan that fails is sent back once with the errors; a second failure, a
timeout, or no model at all makes the caller use the rules planner instead.
"""

from __future__ import annotations

import json
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from app.decide.catalog import CATALOG, PLANNER_TOOLS_BY_INTENT, catalog_prompt
from app.decide.explain import edits_a_file, only_edits_files
from app.decide.intents import WRITE_INTENTS, score_intents
from app.decide.jenkins import never_touch
from app.decide.logtime import with_log_period
from app.decide.period import drafted_period, is_month_to_date, period_args, read_period, review_period
from app.decide.planner import WRITE_TOOLS, Outcome, tier_of, validate_steps
from app.decide.progress import doing
from app.decide.rules import Candidate, Resolution
from app.decide.snapshot import snapshot_ids, to_prompt

logger = logging.getLogger(__name__)

PLAN_TIMEOUT = float(os.environ.get("DECIDE_PLAN_TIMEOUT", "75"))
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="claude-plan")

PlannerIntent = Literal["cost_review", "security", "azure", "cost", "metrics", "health", "logs", "jenkins_read", "ssh", "containers", "operate", "edge", "answer", "explain", "reply", "deploy", "release", "operation", "aws"]


class Arg(BaseModel):
    name: str
    value: str


class Cite(BaseModel):
    kind: Literal["machine", "service", "host", "group", "job", "datasource", "figure", "zone"] = Field(description="What the target is.")
    id: str = Field(description="The snapshot id, e.g. machine:dgx-1, service:qwen36-prod, job:Sprouts/x. For kind figure: the turn it comes from, e.g. turn:-2.")
    confidence: int = Field(description="100 only when the question names it or the chat is clearly about it; lower when you inferred it.")
    reason: str = Field(description="One short sentence: why this target.")


class Step(BaseModel):
    tool: str
    args: list[Arg] = Field(default_factory=list)
    job: str = ""
    targets: list[Cite] = Field(default_factory=list)
    confidence: int = Field(
        default=100,
        description="How sure you are that this step does exactly what the person asked: the right target, values and command. 100 only when every value came from the person, the chat or the snapshot. Below 90 the person reviews the plan before it goes for approval.",
    )
    unsure: str = Field(default="", description="For confidence below 100: what you are not sure of, in one sentence the person can answer.")
    expect: str = Field(default="", description="For a change: what success looks like, checked after the step (e.g. 'nginx -t passes and the block is in the file').")
    undo: str = Field(
        default="",
        description="For a vm.ssh or az.call change: the one command that reverses it (az.call: an az command; vm.ssh: one shell command). For aws.call: JSON {service, operation, params}. Empty when it cannot be undone. Other tools get their undo from code.",
    )


class Option(BaseModel):
    name: str = Field(description="The snapshot id or the exact value the person would pick.")
    why: str


class PlanOut(BaseModel):
    """The plan for one question."""

    intent: PlannerIntent
    kind: Literal["plan", "choice", "reply", "goal"] = Field(
        description=(
            "reply = you answer the question yourself, in full, in markdown, with no live read: explanations, how a flow works "
            "(use the code and pipeline excerpts), how-to, theory, comparisons, general DevOps or any other knowledge, follow-ups from "
            "figures in the chat. plan = live reads (or a change the person ordered) are needed for the answer. choice = only when two or "
            "more real targets fit equally and the answer depends on which. goal = the person ordered an outcome, not a step, and reaching it "
            "needs finding out, changing and checking in several rounds."
        )
    )
    steps: list[Step] = Field(default_factory=list)
    choice_kind: str = Field(default="", description="For a choice: machine, service, job, group or intent.")
    choice_question: str = ""
    options: list[Option] = Field(default_factory=list)
    goal_targets: list[Cite] = Field(default_factory=list, description="For kind=goal: the service, machine or job the goal is about.")
    reply: str = Field(default="", description="For kind=reply: the complete answer the person reads. Specific, structured, cites the excerpt sources it used.")
    reasoning: str = Field(default="", description="One or two sentences on how the plan follows from the question and the snapshot.")
    follow_up: str = Field(
        default="",
        description=(
            "For kind=reply: when something the person named was not found, or the ask is too vague to answer accurately, one short "
            "question back to the person asking for the missing detail (which service, which server, what time, what error). Empty otherwise."
        ),
    )
    suggestions: list[str] = Field(default_factory=list, description="Up to 4 short answers to follow_up the person can click, taken from real names in the snapshot.")


SYSTEM = """You are the Sprouts ops console's agent. You decide how to answer one question. You never run anything; code checks your plan and runs it.
Answer every question. Nothing is out of scope: DevOps theory, how our release, deploy and check flows work, how-to, comparisons, cloud,
Kubernetes, databases, coding, or a question unrelated to ops. Decide the shape yourself:
- kind=reply when you can answer from knowledge, the code and pipeline excerpts, the snapshot and the chat. Write the complete answer
  (markdown, specific to this system where the excerpts allow; name the jobs, scripts, files and steps; say which excerpt you used).
  An "explain the flow" question is answered from the excerpts, never by running the flow.
- kind=plan when the answer needs live data (logs, metrics, health, Azure, a build's console, a server reading) or the person ordered a change.
  Use only targets that exist in the snapshot and cite their ids. Pick the fewest steps (at most 4). Read before writing; a write
  (vm.containers, or vm.ssh with a changing command) only when the person ordered that change. Prefer figures already in recent_turns:
  arithmetic on them is one report.answer step.
- kind=choice when two or more real targets fit and the answer depends on which one: a short or misspelt name close to two
  services, "the backend" or "the api" when several backends exist, two hosts, two environments, two jobs, two tags or two time
  windows. Do not pick one silently. When one target clearly fits best, you may plan it, and the first line of the answer says
  which one you assumed and why.
- kind=goal when the person ordered an outcome and the steps to it are not known yet: "get the staging backend healthy again", "make sure
  metantz-consumer stops restarting", "bring the error rate of X down". No steps: cite goal_targets. A team of agents (research, build, review)
  then works on it round by round until it is reached, and an admin approves every change. Use it only for work on containers, servers and
  Jenkins builds. A question ("why is X down", "is X healthy"), an exact order ("restart X", "deploy X to staging"), a file edit, and any
  AWS, Azure, DNS, nginx or cron work are not goals: plan those as above.
Never answer "not found" as a dead end. If the question names something the snapshot does not have, or is too vague to answer
accurately, say what you searched, give the closest matches from the snapshot, answer whatever you can, and ALWAYS set follow_up to one
short question that asks the person for the missing context, with suggestions taken from real names. The conversation continues
from their answer, so never close such a reply.
Machine args are machine ids without the "machine:" prefix; service args are names without "service:"; job is the path without "job:".
Operations (any change the person orders on servers, nginx, DNS, AWS, cron or Jenkins jobs): plan the whole operation as ordered steps with
the dedicated tools (nginx.site, aws.route53_record, dns.check, vm.certbot, https.check, vm.cron, vm.write_file, vm.edit_file, jenkins.read_config,
jenkins.create_job, aws.call, vm.ssh), reads and checks before changes and a verification step at the end. An admin approves the whole
plan once before any change runs. Never guess a value a change depends on. When the server, the nginx file path, the hosted zone, the
upstream port, the cron name, schedule or user, the Jenkins folder, the GitHub URL or the image name is not in the question, the chat or
the snapshot, return kind=reply: say what you will do, then set follow_up to ask for exactly the missing values, with suggestions from
the snapshot (server ids, zones, paths such as /etc/nginx/sites-available/default or /etc/nginx/conf.d/<name>.conf). When two or more
servers fit, return kind=choice with choice_kind=machine and the server ids. Once the person has answered, plan with their values.
- New DNS name on nginx: nginx.site(add, the person's conf_path) on the server -> aws.route53_record(upsert, A to the server's public IP
  from the snapshot, or the IP the person gave) -> dns.check(name, expect the IP, wait_seconds 180) -> vm.certbot(domain) -> https.check.
- Change an existing file on a server (a script, a config, a unit file): vm.edit_file, one step per file, also when its content is not
  known. It reads the file and backs it up itself. Editing a release or deploy script is intent=operation, never intent=release:
  the script is changed, not run. Steps that must follow (a reload, a restart, a check) come after it when the person ordered them.
- Cron job from a pasted script: vm.cron(install) with the script as given, the name, schedule (five fields) and user.
- New Jenkins pipeline from a GitHub URL and an image name: copy the shape of the existing jobs in the excerpts (build and push to the
  registry, then deploy per environment). One jenkins.create_job per job, each with template = the most similar existing job, the new
  name in the same folder, repo_url, and script = the template's script with the repository, image and job names changed (keep
  credentials ids, agents and stages exactly as the template has them). Nothing is built.
- AWS: reads with aws.call (list_*, describe_*, get_*); a change with aws.call (or aws.route53_record for DNS) only when ordered.
  AWS has no global region. IAM, Route 53, CloudFront, Organizations and Cost Explorer (ce) are global: leave region empty.
  Every other service needs a region: use the region the snapshot shows for that resource. A read whose region is not known
  uses region "all" (it runs in every enabled region). A change always names exactly one region; ask when it is not known.
- Azure: az.call with one az CLI command (no shell syntax): reads (list, show, query, monitor metrics list) and, when ordered, changes
  such as az vm create, az storage account create, az network nsg rule create. Always give -g and -n explicitly.
- Anything else on any source: the closest tool (vm.ssh on a server, az.call, aws.call, jenkins tools). Every change is approved
  by an admin first, and code adds how to undo it.
Accuracy of changes: every value in a change step (server, path, name, IP, zone, size, region, image, port) must come from the
person's words, the chat or the snapshot. For each step set confidence honestly; when a value is inferred (a size, a region, a port,
which of two files) set confidence below 90 and say in unsure what the person should confirm. For a change also set expect (how
success is checked) and, for vm.ssh and az.call changes, undo (the command that reverses it, or empty if nothing can).
- Logs cover the time the person named (last 2 hours, since 3 pm), or the last 30 minutes when they named none. docker logs and
  journalctl over vm.ssh take --since with that time.
- Any other server task (debug, install, edit, restart a unit): vm.ssh, one command per step; reads first. A vm.ssh command is
  one command or a pipe into grep/head/tail/sort/wc/awk (no ";", no "$( )", no "> file"; "2>&1" is fine). sudo is fine.
When the question says "Progress so far", those steps already ran: plan only what is left.
Jenkins orders: when the person orders a deploy, release, patch release or rollback that runs through Jenkins, return kind=plan,
intent=deploy (one service to an environment) or intent=release (GOLD, full or patch release, rollback) and NO steps. Code then
builds the Jenkins plan from the registry, and an admin approves it. Never answer such an order with only a description.
Accuracy: excerpts titled LIVE are what the console actually runs when someone approves a plan. The backend reference engine
(app/agents/release/graphs.py and its scripts) is not run by console chats. When asked how a flow works, describe the LIVE path
first and say plainly where the reference engine differs. Name the exact tag or digest each step uses and when it is read.
Never state something the excerpts do not show; say what is not in them instead.
How to write a reply (it is rendered as markdown in the console):
- Start with one or two plain sentences that answer the question directly. No title line above them.
- Then short sections with "## " headings. Steps go in a numbered list ("1. "), one action per item: bold the action,
  then one sentence with the job, script or file in `code`. Keep each item to two lines at most.
- Use a table only to compare two or more things side by side (3 to 6 rows, short cells, no paragraphs inside cells).
- Put the one or two facts the reader must not miss in a line that starts with "**Key point:**".
- Lists of many names (services, jobs) go on one line, comma separated, after a short label ending with a colon.
- End with a "Sources:" line naming the files or jobs used. No HTML, no emoji, no horizontal rules.
"""
EXPLAIN_ONLY = """
The person asked only for an explanation or an answer, or said not to run anything. Return kind=reply, or a plan of reads only.
Any step that changes something (jenkins.build, jenkins.set_tag, vm.containers, a changing vm.ssh command) is refused.
"""


def _args(step: Step) -> dict[str, str]:
    return {a.name: str(a.value) for a in step.args if a.name}


_ORDER = re.compile(
    r"\b(create|add|set ?up|configure|install|schedule|upsert|point|generate|issue|renew|enable|update|change|write|put|upload|send|"
    r"attach|apply|edit|replace|rename|move|copy|start|stop|restart|reload|delete|remove|deploy|release|run|execute|clean|prune|"
    r"provision|launch|register|grant|allow|open|close|mount|resize|scale|fix|increase|decrease|extend|reduce|raise|lower|bump|"
    r"upgrade|downgrade|disable|revoke|reset|reboot|terminate|destroy|purge|rotate|tag|assign|unassign|deallocate|truncate)\b",
    re.I,
)


def asks_for_write(question: str) -> bool:
    """The person ordered a change. A question about a change ("how do I create ...") is not an order."""
    if any(item.intent in WRITE_INTENTS and item.score >= 40 for item in score_intents(question)):
        return True
    from app.decide.explain import explain_only

    return bool(_ORDER.search(question or "")) and not explain_only(question)


_WORD = re.compile(r"[a-z0-9][a-z0-9_.-]{2,}")
_COMMON = frozenset(
    "the and for with from what why how is are was check show logs log errors error status health service services server servers "
    "deploy release restart stop start prod production staging stage last hour hours minutes today running down slow".split()
)


_OUTCOME = re.compile(r"\b(get|bring|make sure|ensure|keep|restore|recover|stabili[sz]e|heal|solve|sort out|resolve|repair|fix|debug|troubleshoot)\b", re.I)


def close_names(question: str, names: set[str], cutoff: float = 0.75) -> dict[str, list[str]]:
    """Words in the question that are not a name themselves but are close to two or more names (a typo or a short name)."""
    import difflib

    lowered = {n.lower(): n for n in names}
    found: dict[str, list[str]] = {}
    for word in set(_WORD.findall((question or "").lower())):
        if word in lowered or word in _COMMON:
            continue
        hits = difflib.get_close_matches(word, list(lowered), n=4, cutoff=cutoff)
        # Each part of a name counts ("enrichmnt" is close to the "enrichment" in sprouts-enrichment and enrichment-worker),
        # and so does a word inside two names ("enrich").
        for name in lowered:
            parts = [p for p in re.split(r"[-_.]", name) if len(p) >= 4]
            if name not in hits and (difflib.get_close_matches(word, parts, n=1, cutoff=0.85) or (len(word) >= 5 and word in name)):
                hits.append(name)
        if len(set(hits)) >= 2:
            found[word] = [lowered[h] for h in dict.fromkeys(hits)][:4]
    return found


def named_in_full(question: str, names: set[str]) -> list[str]:
    """The names the question gives in full, with any separator ("metantz consumer" is metantz-consumer). A name that is
    only part of a longer one given in the same words is left out."""
    plain = lambda text: " ".join(re.findall(r"[a-z0-9]+", text.lower()))  # noqa: E731
    asked = f" {plain(question or '')} "
    hits = {n: plain(n) for n in names if len(n) >= 4 and plain(n) and f" {plain(n)} " in asked}
    return sorted(n for n, words in hits.items() if not any(words != other and f" {words} " in f" {other} " for other in hits.values()))


def named_by_alias(question: str, snap: dict[str, Any]) -> set[str]:
    """The services the question names by their own container or by an alias only they have ("sproutsbackend" and
    "sprouts backend" are sptsbackend). An alias that is part of another service's name, such as "backend", settles nothing."""
    plain = lambda text: " ".join(re.findall(r"[a-z0-9]+", text.lower()))  # noqa: E731
    rows = {sid.split(":", 1)[-1]: row for sid, row in (snap.get("registry_services") or {}).items() if isinstance(row, dict)}
    owners: dict[str, set[str]] = {}
    for name, row in rows.items():
        for alias in [*(row.get("aliases") or []), row.get("loki") or ""]:
            words = plain(str(alias))
            if len(words) >= 4:
                owners.setdefault(words, set()).add(name)
    names = {n: plain(n) for n in rows}
    asked = f" {plain(question or '')} "
    hits = {
        words: next(iter(who))
        for words, who in owners.items()
        if len(who) == 1 and f" {words} " in asked and not any(words in other for n, other in names.items() if n not in who)
    }
    # "gtm backend" inside "sprouts gtm backend consumers": only the longest wording given counts.
    return {name for words, name in hits.items() if not any(words != other and f" {words} " in f" {other} " for other in [*hits, *[w for w in names.values() if f" {w} " in asked]])}


# Tools that write a file themselves: "add x to nginx at /etc/nginx/conf.d/x.conf" is a file change too.
_FILE_TOOLS = frozenset({"vm.edit_file", "vm.write_file", "nginx.site", "vm.cron", "vm.certbot", "aws.route53_record"})


def check_plan(out: PlanOut, snap: dict[str, Any], question: str, explain: bool = False, chosen: str = "") -> list[str]:
    """Every reason the plan cannot run. Empty means it may run (subject to the approval gate).
    `chosen` is the service the person picked on a choice card."""
    errors: list[str] = []
    ids = snapshot_ids(snap)
    machines = {i.split(":", 1)[1] for i in ids if i.startswith("machine:")}
    services = {i.split(":", 1)[1] for i in ids if i.startswith("service:")}
    jobs = {i.split(":", 1)[1] for i in ids if i.startswith("job:")}
    if out.kind == "reply":
        return [] if out.reply.strip() else ["kind=reply needs the reply text"]
    if out.kind == "goal":
        if explain or not (asks_for_write(question) or _OUTCOME.search(question or "")):
            return ["the person asked a question, not for an outcome; plan the reads that answer it, or reply"]
        if edits_a_file(question):
            return ["a change to a file is kind=plan with vm.edit_file"]
        errors += [f"cited {c.id}, which is not in the snapshot" for c in out.goal_targets if c.id not in ids]
        errors += [f"{c.id} is only {c.confidence}% sure; ask a choice instead of guessing" for c in out.goal_targets if c.confidence < 80]
        return errors
    if out.kind == "choice":
        if len(out.options) < 2:
            errors.append("a choice needs at least two options")
        for o in out.options:
            if ":" in o.name and o.name not in ids:
                errors.append(f"option {o.name} is not in the snapshot")
        # A read of a service named in full needs no question: logs and metrics cover every server it runs on.
        named = named_in_full(question, services)
        if len(named) == 1 and out.choice_kind in {"service", "container", "machine", "host", ""} and out.intent in {"logs", "metrics"} and not asks_for_write(question):
            errors.append(f"the question names {named[0]} in full and the read covers every server it runs on; return kind=plan for {named[0]} instead of asking")
        return errors
    if not out.steps and out.intent in {"deploy", "release"}:
        # A Jenkins order: the rules planner builds it. An explanation never becomes one.
        # Approval still gates every Jenkins write, so Claude's reading of an order is enough; an explanation never is.
        if explain:
            return ["the person asked only for an explanation; answer it with kind=reply"]
        if edits_a_file(question):
            return ["the person orders a change to a file, not a release: use intent=operation with vm.edit_file, and say that a release or deploy is a separate request"]
        return []
    if not out.steps:
        return ["kind=plan needs at least one step"]
    if len(out.steps) > 6:
        errors.append("at most 6 steps")
    # The intent is Claude's label, not a gate: any read tool may answer any question. Writes stay gated below.
    allowed = frozenset(CATALOG) if os.environ.get("DECIDE_CLAUDE_FIRST", "on").lower() != "off" else PLANNER_TOOLS_BY_INTENT.get(out.intent, frozenset())
    write_ok = asks_for_write(question) and not explain
    # The service is settled when the person picked it or named it in full. Asking which one is refused then, so an
    # unsure read of it must not be refused as well: no draft could pass both checks.
    settled = {chosen} - {""} or ({*named_in_full(question, services)} | named_by_alias(question, snap))
    for n, step in enumerate(out.steps, start=1):
        args = _args(step)
        spec = CATALOG.get(step.tool)
        if spec is None:
            errors.append(f"step {n}: {step.tool} is not a tool")
            continue
        if step.tool not in allowed:
            errors.append(f"step {n}: {step.tool} does not fit intent {out.intent} (allowed: {', '.join(sorted(allowed))})")
        for req in spec["required"]:
            if not args.get(req):
                errors.append(f"step {n}: {step.tool} needs {req}")
        for cite in step.targets:
            if cite.kind != "figure" and cite.id not in ids:
                errors.append(f"step {n}: cited {cite.id}, which is not in the snapshot")
            sure = cite.kind == "service" and settled == {cite.id.split(":", 1)[-1]} and tier_of(step.tool, args, step.job) == "T0" and step.tool not in WRITE_TOOLS
            if cite.confidence < 80 and not sure:
                errors.append(f"step {n}: {cite.id} is only {cite.confidence}% sure; ask a choice instead of guessing")
        machine = args.get("machine") or args.get("host") or ""
        if machine and machine not in machines:
            errors.append(f"step {n}: machine {machine} is not in the snapshot")
        service = args.get("service") or ""
        # A container or unit on a server (nginx) need not be a scraped service; a metrics or logs read must be.
        if step.tool in {"prom.query", "obs.service_health", "logs.search"} and service and service != "all" and service not in services:
            errors.append(f"step {n}: service {service} is not in the snapshot")
        job = step.job or args.get("job") or ""
        if job and job not in jobs:
            errors.append(f"step {n}: job {job} is not a Jenkins job")
        if job and never_touch(job):
            errors.append(f"step {n}: {job} is on the never-touch list")
        errors.extend(f"step {n}: {e}" for e in _check_operation(step.tool, args, jobs, machines))
        errors.extend(f"step {n}: {e}" for e in _given_by_person(step.tool, args, question))
        if (step.tool in WRITE_TOOLS or tier_of(step.tool, args, step.job) != "T0") and not write_ok:
            errors.append(
                f"step {n}: {step.tool} changes something, and the person asked only for an explanation"
                if explain
                else f"step {n}: {step.tool} changes something, and the question does not ask for a change"
            )
        if only_edits_files(question) and step.tool not in _FILE_TOOLS:
            from app.decide.planner import ssh_tier

            level = ssh_tier(args.get("command") or "")[0] if step.tool == "vm.ssh" else tier_of(step.tool, args, step.job)
            if level != "T0" or step.tool in WRITE_TOOLS:
                # A changed script is never also run: that is a separate order.
                errors.append(f"step {n}: the person asks only to change the file; do not run it or change anything else, use vm.edit_file")
        if step.tool == "vm.ssh":
            from app.decide.planner import ssh_tier

            tier, why = ssh_tier(args.get("command") or "")
            if tier == "T3":
                hint = "; docker needs no sudo on these servers, so write it without" if re.match(r"\s*sudo\s+docker\s+(image|rmi|builder)\b", args.get("command") or "") else ""
                errors.append(f"step {n}: command refused ({why}){hint}")
            elif tier != "T0" and not write_ok:
                errors.append(f"step {n}: '{args.get('command')}' changes the server ({why}); the question only asks to read")
    # A misspelt or partial name that fits two or more services is never settled silently.
    in_full = set(named_in_full(question, services | machines)) | named_by_alias(question, snap)
    lowered_q = (question or "").lower()
    for word, hits in close_names(question, services | machines).items():
        picked = {(_args(s).get("service") or _args(s).get("machine") or "") for s in out.steps}
        if picked & set(hits) and not picked & in_full and not any(h.lower() in lowered_q for h in picked if h):
            errors.append(f"'{word}' could mean {', '.join(hits)}; return kind=choice with those options instead of picking one")
            break
    edited = [(_args(s).get("machine"), _args(s).get("path")) for s in out.steps if s.tool == "vm.edit_file"]
    if len(set(edited)) != len(edited):
        errors.append("use one vm.edit_file step per file, with everything that must change in its instruction")
    steps = [{"tool": s.tool, "args": _args(s), "job": s.job} for s in out.steps]
    for row in validate_steps(out.intent, {"allowed_tools": sorted(allowed), "writes": write_ok}, steps):
        errors.append(f"step {row['step']}: {row['reason']}")
    return errors


_ABS_PATH = re.compile(r"^/[A-Za-z0-9._/@+-]{1,250}$")
_DNS_NAME = re.compile(r"^(?=.{1,253}$)(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_CRON_FIELD = r"(\*|\d{1,2}(-\d{1,2})?)(/\d{1,2})?(,(\*|\d{1,2}(-\d{1,2})?)(/\d{1,2})?)*"
_CRON = re.compile(rf"^({_CRON_FIELD}\s+){{4}}{_CRON_FIELD}$|^@(reboot|hourly|daily|weekly|monthly|yearly)$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
_UPSTREAM = re.compile(r"^https?://[A-Za-z0-9._-]+(:\d{1,5})?(/[A-Za-z0-9._/-]*)?$")
_PROTECTED = re.compile(r"(^/etc/(passwd|shadow|sudoers|ssh/)|/\.ssh/|\.pem$|\.key$|keyfile\.json|/\.env$|^/boot/|^/proc/|^/sys/)", re.I)


def _check_operation(tool: str, args: dict[str, str], jobs: set[str], machines: set[str]) -> list[str]:
    """Shape checks for the operation tools. The values themselves come from the person or the snapshot."""
    errors: list[str] = []
    path = args.get("path") or args.get("conf_path") or args.get("script_path") or ""
    if tool == "vm.edit_file" and path.startswith("~/"):
        path = f"/home/user{path[1:]}"  # the console resolves the real home folder and checks the real path again
    if path and (not _ABS_PATH.match(path) or ".." in path):
        errors.append(f"{path} is not an absolute file path")
    if path and _PROTECTED.search(path):
        errors.append(f"{path} is a protected system or key file; it is never written")
    if tool in {"nginx.site", "vm.certbot", "aws.route53_record", "dns.check"}:
        name = (args.get("domain") or args.get("name") or "").rstrip(".")
        if not _DNS_NAME.match(name):
            errors.append(f"{name or '(empty)'} is not a DNS name")
    if tool == "nginx.site" and (args.get("action") or "add") == "add":
        if not _UPSTREAM.match(args.get("upstream") or ""):
            errors.append("nginx.site needs upstream as http://host:port (ask the person which port the service listens on)")
    if tool == "vm.cron":
        if not _NAME.match(args.get("name") or ""):
            errors.append("vm.cron needs a short name (letters, digits, - and _)")
        if (args.get("action") or "install") == "install":
            if not _CRON.match((args.get("schedule") or "").strip()):
                errors.append("vm.cron needs a schedule of five cron fields, e.g. 0 2 * * * (ask the person)")
            if not _NAME.match(args.get("user") or ""):
                errors.append("vm.cron needs the Linux user (ask the person)")
            if not (args.get("script") or "").strip() and not args.get("script_path"):
                errors.append("vm.cron needs the script or an existing script_path")
    if tool == "aws.route53_record" and (args.get("type") or "A").upper() not in {"A", "AAAA", "CNAME", "TXT", "MX"}:
        errors.append("record type must be A, AAAA, CNAME, TXT or MX")
    if tool == "aws.call":
        from app.connectors.aws import tier as aws_tier
        from app.decide.planner import _json_args

        raw = args.get("params") or "{}"
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else raw
        except ValueError:
            parsed = None
        if not isinstance(parsed, dict):
            errors.append("aws.call params must be a JSON object")
        level, why = aws_tier(args.get("service") or "", args.get("operation") or "", _json_args(raw))
        if level == "T3":
            errors.append(f"aws.call refused: {why}")
        from app.connectors.aws_scan import GLOBAL_SERVICES

        region = str(args.get("region") or "").strip().lower()
        service = str(args.get("service") or "").strip().lower()
        if level != "T0" and service not in GLOBAL_SERVICES and service != "s3" and region in {"", "all", "*"}:
            errors.append(f"aws.call {service} change must name one region (the region the snapshot shows for the resource); ask when it is not known")
    if tool in {"az.call"}:
        from app.decide.ops import az_tier

        level, why = az_tier(args.get("command") or "")
        if level == "T3":
            errors.append(f"az.call refused: {why}")
    if tool == "jenkins.delete_job" and jobs and (args.get("name") or "").strip("/") not in jobs:
        errors.append(f"{args.get('name')} is not a Jenkins job")
    if tool == "jenkins.create_job":
        name, template = (args.get("name") or "").strip("/"), (args.get("template") or "").strip("/")
        if not name or not template:
            errors.append("jenkins.create_job needs name and template")
        else:
            if name in jobs:
                errors.append(f"a Jenkins job {name} already exists; pick a new name or ask the person")
            if jobs and template not in jobs:
                errors.append(f"template {template} is not a Jenkins job")
            folder = name.rsplit("/", 1)[0] if "/" in name else ""
            if folder and jobs and not any(j.startswith(folder + "/") for j in jobs):
                errors.append(f"folder {folder} does not exist in Jenkins")
            if never_touch(name) or never_touch(template):
                errors.append("that job is on the never-touch list")
        if args.get("repo_url") and not re.match(r"^(https://|git@)[A-Za-z0-9._/:@-]+$", args["repo_url"]):
            errors.append("repo_url must be a GitHub https or ssh URL")
    if tool in {"jenkins.read_config"}:
        job = args.get("job") or ""
        if jobs and job not in jobs:
            errors.append(f"{job} is not a Jenkins job")
    return errors


def _given_by_person(tool: str, args: dict[str, str], question: str) -> list[str]:
    """Values a change must not guess: they come from the person's words (or what they answered when asked)."""
    text = question or ""
    errors: list[str] = []
    if tool == "nginx.site" and (args.get("action") or "add") == "add" and args.get("conf_path") and args["conf_path"] not in text:
        errors.append(
            f"the person did not give the nginx file path ({args['conf_path']} is a guess); return kind=reply and ask which file to use "
            "(suggest /etc/nginx/sites-available/default and /etc/nginx/conf.d/<name>.conf)"
        )
    if tool == "vm.cron" and (args.get("action") or "install") == "install" and args.get("user") and not re.search(rf"\b{re.escape(args['user'])}\b", text):
        errors.append(f"the person did not say which user runs the cron job ({args['user']} is a guess); ask them")
    if tool == "vm.edit_file" and args.get("path") and args["path"].rsplit("/", 1)[-1].lower() not in text.lower():
        errors.append(f"the person did not name that file ({args['path']} is a guess); ask them which file")
    if tool == "vm.write_file" and args.get("path") and args["path"] not in text:
        errors.append(f"the person did not give the file path ({args['path']} is a guess); ask them")
    return errors


_WHY_UNWELL = re.compile(r"\b(degraded|unhealthy|unwell|down|failing|crashing|restarting)\b", re.I)


def _with_health(steps: list[Step], question: str) -> list[Step]:
    """"Why is X degraded" also reads the health board: it holds the rule and the numbers that marked X degraded."""
    if not _WHY_UNWELL.search(question or "") or any(s.tool == "obs.service_health" for s in steps) or len(steps) >= 6:
        return steps
    read = next((s for s in steps if s.tool in {"logs.search", "prom.query"} and _args(s).get("service")), None)
    if read is None or any(tier_of(s.tool, _args(s), s.job) != "T0" for s in steps):
        return steps
    health = Step(tool="obs.service_health", args=[Arg(name="service", value=_args(read)["service"])], targets=[c for c in read.targets if c.kind == "service"])
    return [health, *steps]


def _cost_steps(steps: list[Step], question: str) -> list[Step]:
    """cost.query reads the current month only: for any other period the person names, the review reads it instead."""
    named = review_period(question)
    if not named or is_month_to_date(named) or not any(s.tool == "cost.query" for s in steps):
        return steps
    out: list[Step] = []
    reviewed = any(s.tool == "azure.cost_review" for s in steps)
    for s in steps:
        if s.tool == "cost.query":
            if reviewed:
                continue
            s, reviewed = s.model_copy(update={"tool": "azure.cost_review", "args": []}), True
        out.append(s)
    return out


# Targets a person may pick several of. What to do, a tag or a time stays one answer.
_SEVERAL = frozenset({"machine", "service", "container", "host", "job"})


def to_outcome(out: PlanOut, question: str) -> Outcome:
    intent = "reply" if out.intent == "reply" else out.intent
    intent_res = Resolution("intent", "pick", 100, "claude_planned", Candidate(intent, 100, out.reasoning[:200] or "planned from the snapshot"), [])
    if out.kind == "reply":
        ask = {"question": out.follow_up.strip(), "suggestions": [x.strip() for x in out.suggestions if x.strip()][:4]} if out.follow_up.strip() else None
        return Outcome("reply", intent, resolutions=[intent_res], reply=out.reply, ask=ask)
    if out.kind == "goal":
        named = {c.kind: c.id.split(":", 1)[-1] for c in reversed(out.goal_targets)}
        found = [Resolution(c.kind, "pick", 100, "claude_cited", Candidate(c.id.split(":", 1)[-1], c.confidence, f"{c.reason} (cites {c.id})"), []) for c in out.goal_targets]
        # The planner read a goal into the words, so no setting lets a change of this run go without an admin's approval.
        constraints: dict[str, Any] = {"failure": {}, "service": named.get("service", ""), "question": question, "must_approve": True, "title": f"Goal: {question.split(chr(10))[0]}"[:160]}
        constraints.update({k: named[k] for k in ("machine", "job") if named.get(k)})
        bound = {k: {"value": named[k], "source": "claude_cited"} for k in ("machine", "service", "job") if named.get(k)}
        return Outcome("remediate", "remediate", workflow="fix", resolutions=[Resolution("intent", "pick", 100, "claude_planned", Candidate("remediate", 100, out.reasoning[:200] or "an outcome to reach"), []), *found], bindings=bound, constraints=constraints)
    if out.kind == "choice":
        options = [{"id": f"o{i + 1}", "name": o.name.split(":", 1)[-1] if ":" in o.name else o.name, "score": 60, "why": o.why} for i, o in enumerate(out.options[:4])]
        kind = out.choice_kind or "target"
        res = Resolution(kind, "ask", 69, "claude_choice", None, [Candidate(o["name"], 60, o["why"]) for o in options], reason=out.reasoning)
        choice = {"kind": kind, "question": out.choice_question or f"Which {kind}?", "reason": out.reasoning, "options": options}
        if kind in _SEVERAL:
            choice["multi"] = True
        return Outcome("choice", intent, resolutions=[intent_res, res], choice=choice)
    unclear = read_period(question)[1] if any(s.tool in {"cost.query", "azure.cost_review"} for s in out.steps) else None
    if unclear:
        # A period that is named but cannot be used is asked about, never replaced by the default one.
        return Outcome("reply", intent, resolutions=[intent_res], reply=unclear["reply"], ask={"question": unclear["question"], "suggestions": unclear["suggestions"]})
    resolutions = [intent_res]
    bindings: dict[str, dict[str, Any]] = {}
    steps: list[dict[str, Any]] = []
    seen: set[str] = set()
    for n, s in enumerate(_with_health(_cost_steps(out.steps, question), question), start=1):
        args = _args(s)
        if s.tool in {"logs.search", "prom.query", "obs.service_health"}:
            # The person's own words: the console reads the time window and the environment from them.
            said = args.get("question") or ""
            args["question"] = question if not said or said in question else f"{question}\n{said}"
        if s.tool == "vm.ssh" and args.get("command"):
            args["command"] = with_log_period(args["command"], question)
        if s.tool == "azure.cost_review":
            # The period the person names wins exactly. Without one, the draft may carry it over from the chat
            # ("the same report for that month"); without that too, it is the default.
            named = review_period(question)
            period = named or drafted_period(args)
            args = {k: v for k, v in args.items() if k not in {"days", "from", "to"}} | period_args(period)
            resolutions.append(
                Resolution("window", "pick", 100, "named" if named else "from_the_chat" if period else "default_90_days",
                           Candidate(period["label"], 100, period["note"] or "the period asked for") if period
                           else Candidate(f"the last {args['days']} days", 100, "no period named"), [])
            )
        cited = [int(c.confidence) for c in s.targets if c.kind != "figure"]
        sure = max(0, min(100, min([int(s.confidence or 100)] + cited)))
        if s.unsure.strip() and sure < 100:
            args["_unsure"] = s.unsure.strip()[:300]
        if s.expect.strip():
            args["_expect"] = s.expect.strip()[:300]
        if s.undo.strip() and s.tool in {"vm.ssh", "az.call", "aws.call"}:
            args["undo"] = s.undo.strip()[:600]
        step = {"id": n, "tool": s.tool, "tier": tier_of(s.tool, args, s.job), "args": args, "confidence": sure, "cites": [c.id for c in s.targets]}
        if s.job:
            step["job"] = s.job
        if s.tool == "vm.ssh":
            from app.decide.planner import ssh_tier

            step["tier"] = ssh_tier(args.get("command") or "")[0]
        steps.append(step)
        for c in s.targets:
            if c.id in seen:
                continue
            seen.add(c.id)
            name = c.id.split(":", 1)[-1]
            resolutions.append(Resolution(c.kind, "pick", 100, "claude_cited", Candidate(name, c.confidence, f"{c.reason} (cites {c.id})"), []))
            key = {"machine": "machine", "service": "service", "job": "job", "group": "resource_group", "datasource": "datasource"}.get(c.kind)
            if key and key not in bindings:
                bindings[key] = {"value": name, "source": "claude_cited"}
    if any(s["tool"] == "vm.edit_file" for s in steps):
        # The console reads each file and works out its exact change first, then hands the steps back to be checked.
        constraints = {"allowed_tools": sorted(CATALOG), "steps": steps, "writes": True}
        return Outcome("delegate", intent, workflow="file_edit", resolutions=resolutions, bindings=bindings, constraints=constraints)
    return Outcome("plan", intent, steps=steps, resolutions=resolutions, bindings=bindings)


def plan_with_claude(
    model: Any,
    question: str,
    snap: dict[str, Any],
    history: list[Any],
    pinned: dict[str, Any],
    timeout: float = PLAN_TIMEOUT,
    explain: bool = False,
    excerpts: str = "",
    lessons: str = "",
    objections: str = "",
) -> tuple[Optional[Outcome], str]:
    """(outcome, note). outcome is None when the caller should fall back to the rules planner."""
    if model is None:
        return None, "no model configured"
    from langchain_core.messages import HumanMessage

    from app.decide.slots import system_message

    structured = model.with_structured_output(PlanOut)
    picked = "".join(
        f"\nThe person already chose {k}: {v.get('name')}." + (" Cover every one of them." if len((v.get("extra") or {}).get("picked") or []) > 1 else "")
        for k, v in (pinned or {}).items()
    )
    base = [
        system_message(
            model,
            SYSTEM + (EXPLAIN_ONLY if explain else "") + "\n" + catalog_prompt(),
            "\nSnapshot:\n" + to_prompt(snap),
            ("\n\nCode, config and pipeline excerpts that match the question (read from disk and Jenkins, never run):\n" + excerpts if excerpts else "")
            + ("\n\nLearned from earlier runs and chats on this system (what worked, what failed and what people corrected; use it, do not invent from it):\n" + lessons if lessons else "")
        ),
        *history,
        HumanMessage(content=question + picked + (f"\n\n{objections}" if objections else "")),
    ]
    chosen = str(((pinned or {}).get("service") or {}).get("name") or "")
    messages = list(base)
    failures = 0
    errors: list[str] = []
    for attempt in (1, 2, 3):
        doing("Claude is planning the steps" if attempt == 1 else f"Claude is planning again (try {attempt} of 3)", 25 + 8 * attempt)
        try:
            out: PlanOut = _pool.submit(structured.invoke, messages).result(timeout=timeout)
        except Exception as exc:
            # A timeout or an answer that did not fit the schema is tried once more with a nudge; then the rules answer.
            failures += 1
            logger.info("claude plan failed attempt=%s error=%s", attempt, type(exc).__name__)
            if failures >= 2 or attempt == 3:
                return None, f"the planning model did not answer ({type(exc).__name__})"
            if "Throttl" in type(exc).__name__ or "TooManyRequests" in type(exc).__name__ or "throttl" in str(exc).lower():
                # Bedrock is busy: wait, then ask the same thing again.
                import time as _time

                doing("The planning model is busy, waiting a moment", 34, "fail")
                _time.sleep(float(os.environ.get("DECIDE_THROTTLE_WAIT", "6")))
                continue
            messages = base + [HumanMessage(content="Your last answer could not be read. Return one valid plan object that matches the schema exactly.")]
            continue
        if out is None:
            failures += 1
            if failures >= 2 or attempt == 3:
                return None, "the planning model returned nothing"
            messages = base + [HumanMessage(content="You returned nothing. Return one valid plan object that matches the schema exactly.")]
            continue
        if pinned and out.kind == "choice" and (out.choice_kind or "") in pinned:
            errors = [f"the person already chose {out.choice_kind}; plan with it"]
        else:
            errors = check_plan(out, snap, question, explain, chosen)
        if not errors:
            outcome = to_outcome(out, question)
            doing("The plan passed the checks", 58, "ok")
            return outcome, "planned by Claude" + (" after a correction" if attempt > 1 else "")
        logger.warning("claude plan rejected attempt=%s errors=%s plan=%s", attempt, errors[:4], out.model_dump_json()[:700])
        doing(f"The draft did not pass {len(errors)} check{'' if len(errors) == 1 else 's'}, so it is corrected", 38, "fail")
        messages = base + [HumanMessage(content="Your plan did not pass the checks:\n- " + "\n- ".join(errors[:12]) + "\nReturn a corrected plan.")]
    # The reason is kept with the decision, so a plan that fell back to the rules can be explained later.
    return None, f"the drafted plan did not pass the checks: {'; '.join(errors[:2])[:300]}"


__all__ = ["PlanOut", "Step", "Cite", "Arg", "Option", "check_plan", "plan_with_claude", "to_outcome", "asks_for_write", "PLAN_TIMEOUT"]
