"""What a sentence orders Jenkins to do: start a pipeline, stop one, or neither.

Naming a deploy is not ordering one. "abort the sprouts backend deploy", "delete the dev deploy job", "start investigating
the deploy failure" and "do we have a deploy job" all carry the word deploy, and none of them may start a build. So the
verb that opens a clause decides, never a word found somewhere in the sentence. What is not clearly an order goes to
Claude, which reads the whole question.
"""

from __future__ import annotations

import re

_POLITE = re.compile(
    r"^(?:[\s,:;.!-]*(?:hey|hi|hello|ok|okay|now|so|pls|plz|please|kindly|just|also|then|and|again|quickly|immediately|urgently|"
    r"(?:can|could|would|will) you|i (?:want|need|would like|had asked|asked)(?: you)? to|i'd like(?: you)? to|(?:you|we) (?:need|have) to|need to|let'?s|"
    r"go ahead(?: and)?|proceed (?:to|and)|(?:in|from|on|using|via) (?:the )?jenkins)\b)*[\s,:;.!-]*",
    re.I,
)
_CLAUSE = re.compile(r"[\n;,]|[.!?](?=\s|$)|\b(?:and then|after that|and|then|but)\b", re.I)

_DEPLOY = re.compile(r"^(?:re-?deploy|deploy|roll ?out)\b", re.I)
_RUN = re.compile(r"^(?:re-?run|run|re-?trigger|trigger|re-?build|build|re-?start|start|execute|launch|kick ?off)\b", re.I)
_TRIGGER = re.compile(r"^(?:re-?)?trigger\b", re.I)
_SHIP = re.compile(r"^(?:release|push|ship|promote)\b", re.I)
_STOP = re.compile(r"^(?:stop|abort|cancel|kill|halt|terminate|interrupt)\b", re.I)
_RELEASE = re.compile(r"^(?:re-?run|run|start|perform|do|execute|trigger|make|release|ship|promote|patch|roll ?back|revert|deploy|go for|kick ?off|cherry[- ]pick)\b", re.I)
_OTHER = re.compile(
    r"^(?:check|verify|show|tell|list|give|explain|describe|find|look|investigate|debug|analy[sz]e|monitor|watch|read|get|fetch|compare|summari[sz]e|"
    r"restart|stop|start|delete|remove|disable|enable|create|add|set ?up|configure|install|update|upgrade|edit|change|modify|rename|fix|repair|resolve|"
    r"clean|clear|prune|scale|resize|reboot|notify|send|mail|email me|report|test|confirm|wait|let me|make sure|ensure|run|execute|roll ?back|revert|scan|ssh|log ?in|connect|"
    r"why|what|which|when|where|who|how|is|are|do|does|did|was|were|has|have|should|if)\b",
    re.I,
)

_PIPELINE = re.compile(r"\b(?:deploy|deployment|deploys|pipelines?|jobs?|builds?|jenkins)\b", re.I)
_JOB = re.compile(r"\b(?:deploy|deployment|deploys|pipelines?|jobs?|builds?)\b", re.I)  # "restart jenkins" runs no pipeline
# The word after "deploy" makes it a noun: "deploy logs of X", "deploy failed again".
_NOUN = re.compile(r"^\W*(?:logs?|status|history|failures?|failed|fails|errors?|time|duration|report|results?|plan|steps|process|flow|script|config|key|user|is|was|has|did|keeps?)\b", re.I)
# "run a check on the deploy", "start investigating the deploy", "run docker build": the deploy is not what is run.
_NOT_A_BUILD = re.compile(
    r"\b(?:investigat\w*|check\w*|scan\w*|tests?|testing|analy\w*|review\w*|look\w*|debug\w*|diagnos\w*|reports?|audit\w*|monitor\w*|watch\w*|health|commands?|"
    r"quer(?:y|ies)|scripts?|fix\w*|docker|npm|yarn|containers?|cron\w*|sudo|df|logs?|read\w*|image|comparison|list)\b",
    re.I,
)
_NOT_SHIPPED = re.compile(r"\b(?:branch|code|commits?|git|image|tag|notes?|changes to|file|config)\b", re.I)
_LOWER_ENV = re.compile(r"\b(?:to|on|in|into)\s+(?:the\s+)?(?:dev|development|staging|stage|test)\b", re.I)
_RELEASE_NAME = re.compile(r"\b(?:patch(?:\s+release)?|(?:full|production|gold|single[- ]service)\b[^.?!]{0,30}\brelease|gold|roll ?back|revert|cherry[- ]pick)\b", re.I)
_NOT_A_RELEASE = re.compile(
    r"\b(?:notes?|scripts?|history|logs?|status|plan|report|checks?|review|config\w*|settings?|files?|nginx|migration|commit|database|db|table|branch name|calendar|"
    r"security patch\w*|os|kernel|packages?|dry[- ]?run)\b",
    re.I,
)

# A deploy runs the moment it is planned. An order for later, or for "if ...", must not start now.
_WAITS = re.compile(
    r"\b(?:tomorrow|tonight|later(?: today)?|this evening|next (?:week|month|mon|tues|wednes|thurs|fri|satur|sun)\w*|on (?:mon|tues|wednes|thurs|fri|satur|sun)day|"
    r"at \d{1,2}(?::\d\d|\s*(?:am|pm|o'?clock))\S*|in \d+ (?:min|hour|hr|day)\w*|every (?:day|night|hour|week|morning|\d+)\w*|daily|nightly|weekly|"
    r"(?:only )?(?:if|unless|once|when|whenever|until|as soon as)\b(?! (?:it|this|that|anything|something|there is an?)\b[^,.]{0,20}\b(?:fail|break|crash|error|goes? wrong)\w*)|"
    r"after (?!(?:the |that|this|it)?\s*(?:deploy|build|pipeline|that|this|it)\w*\b))",
    re.I,
)
_EVERYTHING = re.compile(r"\b(?:everything|(?:all|every|each)(?: of)?(?: the| our| my)?(?: \w+)? (?:services?|pipelines?|jobs?|apps?|applications?|microservices?))\b", re.I)


def clauses(text: str) -> list[tuple[int, str]]:
    """(start, words) of every clause, without the polite words in front of it."""
    found: list[tuple[int, str]] = []
    at = 0
    for cut in [*_CLAUSE.finditer(text or ""), None]:
        part = (text or "")[at : cut.start() if cut else None]
        lead = _POLITE.match(part)
        skip = lead.end() if lead else 0
        if part[skip:].strip():
            found.append((at + skip, part[skip:]))
        at = cut.end() if cut else at
    return found


def _joined(text: str) -> list[tuple[int, str, str]]:
    """Clauses with the text up to the next clause that has a verb: "stop the frontend and backend deploys" is one order."""
    parts = clauses(text)
    out: list[tuple[int, str, str]] = []
    for n, (at, clause) in enumerate(parts):
        end = next((a for a, c in parts[n + 1 :] if any(p.match(c) for p in (_DEPLOY, _RUN, _SHIP, _STOP, _OTHER))), len(text))
        out.append((at, clause, text[at + len(clause) : end]))
    return out


def _kind(clause: str, names_target: bool, tail: str = "") -> str:
    """start | stop | other | "" (no verb of its own, so it continues the clause before it)."""
    if head := _DEPLOY.match(clause):
        return "other" if _NOUN.match(clause[head.end() :]) else "start"
    if head := _STOP.match(clause):
        rest = clause[head.end() :]
        return "stop" if _PIPELINE.search(rest + tail) and not re.search(r"\b(?:containers?|cron\w*|process)\b", rest, re.I) else "other"
    if head := _RUN.match(clause):
        rest = clause[head.end() :]
        if _NOT_A_BUILD.search(rest) or _RELEASE_NAME.search(rest):
            return "other"
        named = _JOB.search(rest + tail) or re.search(r"\bagain\b", rest, re.I) or (_TRIGGER.match(clause) and names_target)
        return "start" if named else "other"
    if head := _SHIP.match(clause):
        rest = clause[head.end() :]
        return "start" if names_target and _LOWER_ENV.search(rest) and not _NOT_SHIPPED.search(rest) else "other"
    if re.match(r"^again with\b", clause, re.I):
        return "start"
    return "other" if _OTHER.match(clause) else ""


def deploy_order(text: str, names_target: bool = False) -> str:
    """start when the sentence orders a pipeline to run, stop when it orders a running one to stop, else ""."""
    for _, clause, tail in _joined(text or ""):
        kind = _kind(clause, names_target, tail)
        if kind in {"start", "stop"}:
            return kind
        if kind == "other":
            return ""  # the sentence opens with something else: Claude reads the whole of it
    return ""


_NEVER = re.compile(
    r"^(?:check|verify|show|tell|list|give|explain|describe|find|look|investigate|debug|analy[sz]e|monitor|watch|read|get (?:me )?(?:the )?(?:logs?|status|details)|compare|summari[sz]e|"
    r"delete|remove|disable|create|rename|clean|scan|stop|abort|cancel|kill|halt|terminate|why|what|which|when|where|who|how|is|are|did|was|were|has|have|do (?:we|i|you)|does|should)\b",
    re.I,
)


def never_deploys(text: str) -> bool:
    """The sentence opens with a check, a stop, a change to the job itself or a question, and orders no deploy after it."""
    parts = [clause for _, clause in clauses(text)]
    return bool(parts) and bool(_NEVER.match(parts[0])) and not any(_kind(p, True) == "start" for p in parts)


def split_after_order(text: str, names_target: bool = False) -> tuple[str, str]:
    """ "deploy X to staging and restart nginx" -> the deploy, and what is asked after it. The words of the second
    order never name a target of the first."""
    started = False
    for at, clause, tail in _joined(text):
        kind = _kind(clause, names_target, tail)
        if kind == "start":
            started = True
        elif started and kind in {"other", "stop"}:
            first = _tidy(text[:at])
            return first, text[at:].strip()
    return text, ""


def _tidy(text: str) -> str:
    return re.sub(r"(?:[\s,;.]|\b(?:and|then|after that|but|also|please)\b)+$", "", text, flags=re.I)


_CONTAINER = re.compile(r"^(?:re-?start|start|stop|bounce|bring (?:up|down|back up)|kill|recreate|reboot)\b", re.I)


def container_order(text: str) -> bool:
    """An order to start, stop or restart something. "start investigating nginx" and "why did it restart" are not."""
    for _, clause in clauses(text):
        if head := _CONTAINER.match(clause):
            return not re.match(r"^\s+(?:(?:an?|the)\s+)?(?:investigat|check|look|debug|analy|monitor|review|scan|collect|with|by|from|over)\w*", clause[head.end() :], re.I)
    return False


_FIX = re.compile(r"^(?:(?:debug|diagnose|investigate|troubleshoot|find|check|look into)\b.{0,60}?\b(?:and|then) )?(?:fix|repair|resolve|remediate|troubleshoot|heal|recover)\b", re.I)
# A change to a file or a setting is planned as that change, not searched for by the repair loop.
_FIX_A_FILE = re.compile(r"\b(?:typo|script|cron\w*|dns|record|certificate|ssl|permissions?|ownership|config\w*|setting|header|redirect|upstream|firewall|password|users?|branch|code|bug|test|pipeline script|jenkinsfile)\b", re.I)


def fix_order(text: str) -> bool:
    """An order to repair something that is broken: "fix nginx on sprouts-test-app", "debug the backend and fix it"."""
    parts = [clause for _, clause in clauses(text)]
    if any(_kind(p, True) == "start" for p in parts) or _FIX_A_FILE.search(text or ""):
        return False
    return any(_FIX.match(part) for part in parts)


def release_order(text: str) -> bool:
    """An order to run a release workflow: patch, full, GOLD or a rollback of a service."""
    for _, clause in clauses(text):
        if _RELEASE.match(clause):
            return bool(_RELEASE_NAME.search(clause)) and not _NOT_A_RELEASE.search(clause)
        if _OTHER.match(clause):
            return False
    return False


def waits_for(text: str) -> tuple[str, str]:
    """(the words that ask to wait, the order without them), or two empty strings."""
    found = _WAITS.search(text or "")
    if not found:
        return "", ""
    return " ".join(text[found.start() :].split())[:120], _tidy(text[: found.start()])


def names_everything(text: str) -> bool:
    return bool(_EVERYTHING.search(text or ""))


__all__ = ["clauses", "container_order", "deploy_order", "fix_order", "names_everything", "never_deploys", "release_order", "split_after_order", "waits_for"]
