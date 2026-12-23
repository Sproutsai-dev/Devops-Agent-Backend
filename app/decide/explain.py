"""Does the person want something run, or only an answer?

These checks never pick what to do; Claude does that. They only decide two safety questions:

* ``explain_only``: the person asked to explain, describe or answer, or said not to run anything. Such a
  question can never produce a step that changes anything, whatever the planner drafts.
* ``asks_to_run``: the sentence carries an explicit order to run something (deploy X, restart Y, run the
  release). Only such a sentence may take the Jenkins fast path, which skips the model.
"""

from __future__ import annotations

import re

_DONT_RUN = re.compile(
    r"\b(do not|don't|dont|do n't|without|never|no need to|not to)\b[\s\S]{0,30}\b(trigger\w*|run\w*|execut\w*|deploy\w*|start\w*|build\w*|"
    r"release\w*|restart\w*|stop\w*|touch\w*|change\w*|delet\w*|remov\w*|drop\w*|kill\w*|modif\w*|push\w*|apply|do anything|kick\w* off)\b"
    # Hinglish: "kuch run mat karna", "deploy mat karo", "chalana mat".
    r"|\b(run|deploy|trigger|execute|restart|chala\w*|kar\w*)\s+(mat|nahi|nahin)\b|\bmat\s+(kar\w*|chala\w*|run|deploy)\b"
    r"|\b(explain|answer|describe|tell me) only\b|\bonly (explain|answer|describe|tell)\b|\bjust (explain|tell|describe|answer)\b"
    r"|\bdry[- ]?run\b|\bno execution\b|\bwithout execution\b|\bread[- ]only\b|\btheory\b|\bhypothetical\w*\b",
    re.I,
)
_EXPLAIN = re.compile(
    r"^\s*(explain|describe|walk me through|what is|what are|what's|whats|what does|what do|how does|how do|how is|how are|how can|how would|"
    r"how should|why does|why do|why is|why are|why would|when should|when does|which|who|where|can you explain|could you explain|tell me about|"
    r"what happens|what would|is it|is there|are there|should i|should we|compare|difference between|define|summari[sz]e|give me an overview|"
    r"if|can|could|would|does|do|is|are|after|before|as an?|draw|sketch|diagram|outline|list the steps|samjhao|samjha\w*|batao|bata\w*)\b"
    r"|\b(explain|walk me through|overview of|the flow (of|for)|flow for|how .* works?|what is the (process|flow|procedure|difference))\b"
    r"|\b(which|what) (one|tag|image|digest|job|version|jobs|services?)\b[^.?!]{0,20}\b(would|will|does|do|gets?)\b",
    re.I,
)
_RUN = re.compile(
    r"^\s*(please\s+)?(deploy|redeploy|release|run|start|stop|restart|trigger|kick off|perform|do|execute|build|roll ?back|promote|patch|rebuild|"
    r"create|delete|remove|scale|clean ?up|clear|purge|apply|go ahead|proceed)\b"
    r"|\b(can you|could you|please|i want you to|i need you to|go ahead and|let's|lets)\s+(deploy|redeploy|release|run|start|stop|restart|trigger|"
    r"kick off|perform|execute|build|roll ?back|promote|rebuild|create|delete|remove|scale|clean ?up|clear|purge)\b",
    re.I,
)


def explain_only(question: str) -> bool:
    """True when the person wants an answer and nothing run. A "don't run" phrase always wins."""
    text = (question or "").strip()
    if _DONT_RUN.search(text):
        return not _edit_but_do_not_run(text)
    return bool(_EXPLAIN.search(text)) and not _RUN.search(text)


def asks_to_run(question: str) -> bool:
    from app.decide.orders import deploy_order

    text = (question or "").strip()
    if deploy_order(text, names_target=True) and not _DONT_RUN.search(text):
        return True
    return bool(_RUN.search(text)) and not _DONT_RUN.search(text)


_EDIT_FILE = re.compile(
    r"\b(update|edit|change|modify|fix|correct|rewrite|adjust|replace|add|remove|set)\b[^?]{0,200}?"
    r"(?<![\w:/])(~?/)?(?:[\w.-]+/)*[\w.-]+\.(sh|bash|py|js|ts|conf|cfg|ini|ya?ml|json|toml|service|timer|env|txt|properties|sql|xml)\b",
    re.I | re.S,
)


def edits_a_file(question: str) -> bool:
    """The person orders a change to a named file (update release_branch.sh), whatever that file is for."""
    return bool(_EDIT_FILE.search(question or ""))


_ALSO_RUN = re.compile(
    r"\b(run|execute|start|stop|restart|reload|deploy|redeploy|trigger|launch|perform|build|enable|disable|install|kill|chmod|chown|copy|move|rename|delete)\b", re.I
)


_NOT_RUN_IT = re.compile(r"\b(do not|don't|dont|do n't|without|never|no need to|not to)\s+(also\s+|ever\s+)?(run|runn?ing|execut(e|ing)|trigger(ing)?|start(ing)?|deploy(ing)?|releas(e|ing))\b", re.I)


def _edit_but_do_not_run(text: str) -> bool:
    """ "Update azure-release.sh ... do not run it": the change is ordered, only the run is not."""
    rest = _NOT_RUN_IT.sub(" ", text)
    return rest != text and edits_a_file(rest) and not _DONT_RUN.search(rest) and not _EXPLAIN.search(rest)


def only_edits_files(question: str) -> bool:
    """The person orders a change to a file and nothing else: no word asks to run, restart or deploy anything."""
    return edits_a_file(question) and not _ALSO_RUN.search(_NOT_RUN_IT.sub(" ", question or ""))


_SPLIT = re.compile(r"(?:,?\s+(?:and\s+then|and\s+after\s+that|then|after\s+that|and\s+also|and)\s+|[.;]\s+(?:then\s+|now\s+|also\s+)?)", re.I)


def split_order(question: str) -> str:
    """The order inside a mixed ask ("explain the release flow and then deploy sptsbackend to staging").

    Returns the order part, or "" when there is none. The explanation is answered now; the order becomes a
    separate plan the person starts with one click, which an admin approves like any other change."""
    text = (question or "").strip()
    if _DONT_RUN.search(text):
        return ""
    parts = _SPLIT.split(text)
    if len(parts) < 2 or not _EXPLAIN.search(parts[0]):
        return ""
    for n in range(1, len(parts)):
        tail = " ".join(parts[n:]).strip(" .")
        if _RUN.match(tail) and len(tail.split()) >= 2:
            return tail[0].upper() + tail[1:]
    return ""


__all__ = ["edits_a_file", "only_edits_files", "explain_only", "asks_to_run", "split_order"]
