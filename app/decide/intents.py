"""Intent scoring for every question.

Each intent collects points from the words that signal it. Confidence follows the same rules
as every other choice: a clear winner (at least 50 points and 25 ahead) is 100; close calls ask.
Several read intents in one sentence ("logs and metrics") are one compound read. A write intent
that competes with another intent always asks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.decide.orders import container_order, deploy_order
from app.decide.period import is_month_to_date, read_period

WRITE_INTENTS = frozenset({"deploy", "release", "containers", "remediate", "operate"})
READ_INTENTS = frozenset({"logs", "metrics", "azure", "health", "jenkins_read", "cost", "cost_review", "security", "ssh", "edge"})

LABELS = {
    "deploy": "Deploy",
    "release": "Run a release workflow",
    "containers": "Start, stop, or restart containers",
    "remediate": "Investigate and fix the last failure",
    "logs": "Read logs",
    "metrics": "Read metrics",
    "azure": "Check Azure resources",
    "health": "Check service health",
    "jenkins_read": "Read a Jenkins build",
    "cost": "Azure cost",
    "cost_review": "Review Azure cost and VM usage, and recommend savings",
    "security": "Audit the security of the clouds, servers, DNS and monitoring",
    "ssh": "Run a command on a server",
    "edge": "Ask the sub-agent on a server",
    "operate": "Run the operation you asked for (create, change, delete, clean up)",
    "reply": "Answer without running anything",
}

# Words that ask for a change no dedicated workflow covers. They score below the floor on their own, so
# a bare verb asks first; a verb with a named object ("clear the redis cache") is a clear operation.
_OPERATE_VERB = r"\b(create|delete|remove|drop|truncate|insert|update|upgrade|install|uninstall|scale|resize|kill|clean ?up|clear|purge|prune|rotate|reboot|enable|disable|mount|unmount|apply|rename|modify|grant|revoke|flush|reload|chmod|chown|add)\b"
_OPERATE_OBJECT = r"\b(database|db|table|collection|index|cache|redis|mongo|postgres|mysql|nginx|config|cron|crontab|file|folder|directory|disk|volume|image|images|user|users|permission|permissions|package|certificate|cert|firewall|port|process|pid|vm|server|node|replica|replicas|queue|topic|bucket|secret rotation|log files?|logs folder|swap)\b"

_SAVE = r"\b(reduc\w*|cut|cutting|lower|lowering|optimi[sz]\w*|sav(e|es|ing|ings)|estimat\w*|recommend\w*|report)\b"
_MONEY = r"\b(cost|costs|spend|spending|bill|billing|cloud cost|pricing|price)\b"

_USED = r"\b(usage|utili[sz]ation|consumption|usages)\b"
# A stretch of weeks or more. Shorter and named periods ("the last 2 days", "October") are read by _names_a_period.
_LONG = r"\b(\d{2,3}[\s-]*days?|(\d{1,2}|two|three|six)[\s-]*(weeks?|months?|quarters?)|(last|past|previous) (month|quarter|year))\b"

# A cost or usage report for any named period, also a short one ("azure usage for the last 7 days", "storage usage in October").
_REPORT = r"\b(usage|usages|utili[sz]ation|consumption|report|estimat\w*)\b"
_ESTATE = r"\b(azure|storage accounts?|key ?vaults?|vms|virtual machines|(vm|our|my) usage|(all|every|our|my) (resources?|vms?))\b"
# Words that ask for another read: one host's metrics, logs, builds, health.
_OTHER_READ = r"\b(cpu|memory|ram|disk|latency|logs?|errors?|exceptions?|deploy\w*|builds?|jenkins|containers?|health\w*|status|incidents?|security|down|slow|fail\w*|restart\w*|backups?)\b"

_SIGNALS: dict[str, list[tuple[str, int]]] = {
    "deploy": [(r"\b(deploy|deploying|redeploy|re-deploy|rollout|roll out)\b", 60), (r"\b(run|build|trigger) (it|that|this|the job|the pipeline) again\b|\bagain with\b", 50)],
    "release": [(r"\b(patch release|full release|gold|full production release|production release)\b", 70), (r"\b(rollback|roll back|cherry[- ]pick)\b", 70)],
    "remediate": [(r"\b(fix|resolve|repair|remediate)\b", 70)],
    "containers": [(r"\b(restart|stop|start)\b[\s\S]{0,40}\b(containers?|services?|nginx|consumers?)\b", 60), (r"\b(containers?|services?)\b[\s\S]{0,30}\b(restart|stop|start)\b", 40)],
    "logs": [(r"\b(logs?|log lines|stack ?traces?|loki)\b", 60), (r"\bgrafana\b[\s\S]*\b(errors?|exceptions?)\b", 20)],
    "metrics": [(r"\b(metrics?|cpu|memory|latency|throughput|prometheus|requests per)\b", 60), (r"\bgrafana\b", 15), (r"\b(slow|slower|slowness|sluggish|lagging|laggy|performance|high load|hanging)\b", 55)],
    "azure": [(r"\b(azure|resource groups?)\b", 60)],
    "health": [(r"\b(health|healthy|status|is (it|\w+) (up|down))\b", 45)],
    "jenkins_read": [(r"\bbuild\s*#?\s*\d{1,8}\b", 50), (r"\b(console|failed build|which tests?|why did the build)\b", 30), (r"\bjenkins\b", 25)],
    "cost": [(r"\b(cost|spend|spending|bill|billing)\b", 60)],
    # "a report to reduce the cost", "estimate savings", "rightsize the VMs", "idle or unused resources".
    "cost_review": [
        (_SAVE + r"[\s\S]{0,120}" + _MONEY, 90),
        (_MONEY + r"[\s\S]{0,120}" + _SAVE, 90),
        # "usage of my VMs, storage accounts and key vaults for the last 90 days", "what did Azure cost last quarter", "forecast".
        (_USED + r"[\s\S]{0,160}" + _MONEY + r"|" + _MONEY + r"[\s\S]{0,160}" + _USED, 90),
        (r"(?=[\s\S]*" + _USED + r")(?=[\s\S]*" + _LONG + r")(?=[\s\S]*\b(azure|storage accounts?|key ?vaults?|vms?|virtual machines?|(all|every|our|my) resources?)\b)", 85),
        (r"(?=[\s\S]*" + _MONEY + r")(?=[\s\S]*" + _LONG + r")", 85),
        (_MONEY + r"[\s\S]{0,80}\b(forecast\w*|predict\w*|projection)\b|\b(forecast\w*|predict\w*|projection)\b[\s\S]{0,80}" + _MONEY, 90),
        (r"\b(right-?siz\w*|underutili[sz]ed|over-?provisioned|idle (vms?|resources|machines)|unused resources|finops)\b", 85),
    ],
    "ssh": [(r"\b(ssh|sign in to|log ?in to|connect to)\b", 70), (r"\b(docker ps|df -h|disk|free -m|uptime|inode|listening ports)\b", 45)],
    "edge": [(r"\b(sub-agent|subagent)\b", 80)],
    "operate": [(_OPERATE_VERB, 45), (_OPERATE_VERB + r"[\s\S]{0,60}" + _OPERATE_OBJECT, 25)],
    "reply": [(r"\b(explain|summari[sz]e|summary|describe|walk me through)\b", 45), (r"\b(attached|this file|the file|document|pdf|report)\b", 20)],
}

_NEGATED_WRITE = re.compile(r"\b(do not|don't|dont|without|never)\b[\s\S]{0,40}\b(deploy|build|start|stop|restart|release|fix)\b")
_QUESTION = re.compile(r"^\s*(what|which|where|why|how|who|when|show|list|tell|can you tell|do you know)\b")


def _names_a_period(low: str) -> bool:
    """A cost or usage question about a named period. This month's plain cost stays the short cost read."""
    if re.search(_OTHER_READ, low):
        return False
    cost = re.search(_MONEY, low)
    usage = re.search(_REPORT, low) and re.search(_ESTATE, low)
    if not cost and not usage:
        return False
    period, unclear = read_period(low)
    if not period:
        return bool(unclear)  # a date with two readings is asked about by the same planner step
    return bool(usage) or not is_month_to_date(period)


@dataclass
class IntentScore:
    intent: str
    score: int


def score_intents(text: str, names_target: bool = False) -> list[IntentScore]:
    low = (text or "").lower()
    scores: dict[str, int] = {}
    for intent, signals in _SIGNALS.items():
        total = 0
        for pattern, points in signals:
            if re.search(pattern, low):
                total += points
        if total:
            scores[intent] = min(total, 100)
    if scores.get("cost_review", 0) < 85 and _names_a_period(low):
        scores["cost_review"] = 85
    # Naming a deploy is not ordering one ("abort the deploy", "check why the deploy failed"): only an order counts.
    order = deploy_order(text or "", names_target)
    if order:
        scores["deploy"] = max(60, scores.get("deploy", 0))
        for other in ("containers", "jenkins_read", "operate", "remediate"):
            if other in scores:
                scores[other] = max(0, scores[other] - 40)
    else:
        scores.pop("deploy", None)
    # "restart sproutsbackend" names its target without the word container.
    if names_target and re.search(r"\b(restart|stop|start)\b", low) and not {"containers", "deploy", "release"} & set(scores):
        scores["containers"] = 50
    if "containers" in scores and not container_order(text or ""):
        scores["containers"] = max(0, scores["containers"] - 60)
    # A sentence that says not to deploy, or asks how deploys work, is not a write.
    asked = bool(_NEGATED_WRITE.search(low) or _QUESTION.search(low))
    if asked:
        for intent in WRITE_INTENTS:
            if intent in scores:
                scores[intent] = max(0, scores[intent] - 60)
                # What is left of a write inside a question is noise, not a second meaning.
                if scores[intent] < 20:
                    scores[intent] = 0
    # "delete old log files": the log words name the object of the operation, not a log read.
    if not asked and scores.get("operate", 0) >= 70:
        for intent in ("logs", "metrics", "health", "ssh", "azure"):
            if intent in scores:
                scores[intent] = max(0, scores[intent] - 40)
    # These tools read Azure only. A question about the AWS bill alone must not be answered with Azure figures.
    if re.search(r"\b(aws|amazon|ec2|s3)\b", low) and not re.search(r"\bazure\b", low):
        scores.pop("cost_review", None)
        scores.pop("cost", None)
    # A savings review reads Azure, cost and usage metrics together; those words are its inputs, not separate asks.
    if scores.get("cost_review", 0) >= 85:
        for intent in ("metrics", "azure", "cost", "health", "reply", "logs"):
            if intent in scores:
                scores[intent] = max(0, scores[intent] - 70)
    # "Azure cost" is a cost question; the word Azure only names where the cost comes from.
    if "cost" in scores and "azure" in scores:
        scores["azure"] = max(0, scores["azure"] - 40)
    # A dedicated workflow (deploy, release, containers, fix) is more precise than the general operation.
    if "operate" in scores and {"deploy", "release", "containers", "remediate"} & set(scores):
        scores["operate"] = max(0, scores["operate"] - 40)
    # "restart loop" is a symptom, not an order.
    if re.search(r"\brestart loop\b|\bonly if\b", low) and "containers" in scores:
        scores["containers"] = max(0, scores["containers"] - 60)
    ranked = sorted((IntentScore(k, v) for k, v in scores.items() if v > 0), key=lambda s: s.score, reverse=True)
    return ranked


@dataclass
class IntentDecision:
    intent: str
    intents: list[str]
    confidence: int
    rule: str
    candidates: list[IntentScore]


_NAMED_RELEASE = re.compile(r"\s*(?:please\s+)?(?:deploy|roll ?out|ship|run|start|do)\s+(?:(?:a|an|the|this)\s+)?(?:patch|(?:single[- ]service\s+)?full(?:\s+production)?)\s+release\b", re.I)


def decide_intent(text: str, names_target: bool = False) -> IntentDecision:
    ranked = score_intents(text, names_target)
    if not ranked:
        return IntentDecision("other", ["other"], 100, "no_tool_words", [])
    top = ranked[0]
    strong = [item for item in ranked if item.score >= 50]
    # Several read intents together are one compound read ("logs and metrics for X").
    if strong and all(item.intent in READ_INTENTS for item in strong) and len(strong) > 1:
        return IntentDecision(top.intent, [item.intent for item in strong], 100, "compound_read", ranked)
    second = ranked[1].score if len(ranked) > 1 else 0
    if top.score >= 50 and top.score - second >= 25:
        return IntentDecision(top.intent, [top.intent], 100, "clear_winner", ranked)
    if top.score >= 50 and {item.intent for item in strong} == {"release", "deploy"} and _NAMED_RELEASE.match(text or ""):
        return IntentDecision("release", ["release"], 100, "names_the_release", ranked)  # "deploy patch release for X"
    # A read intent with a weaker read intent beside it is still a read.
    if top.score >= 50 and top.intent in READ_INTENTS and (len(ranked) < 2 or ranked[1].intent in READ_INTENTS):
        return IntentDecision(top.intent, [top.intent], 100, "read_leads", ranked)
    if top.score < 50 and top.intent not in WRITE_INTENTS and all(item.intent not in WRITE_INTENTS for item in ranked):
        # Weak read signals only: the question is answered by reading, never by writing.
        return IntentDecision(top.intent, [item.intent for item in ranked], 100, "weak_reads_only", ranked)
    gap = top.score - second
    confidence = min(99, 70 + gap) if top.score >= 50 else top.score
    return IntentDecision(top.intent, [top.intent], confidence, "gap_below_25" if top.score >= 50 else "weak_match", ranked)
