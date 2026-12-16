"""Rewrite a Jenkins pipeline's tag and branch without touching the rest of the job."""

from __future__ import annotations

import re


def _one(pattern: re.Pattern[str], text: str) -> list[re.Match[str]]:
    return list(pattern.finditer(text))


def _replace_assignment(text: str, name: str, value: str) -> tuple[str, str | None]:
    # A pipeline parameter: string(name: 'TAG', defaultValue: '0.01.28.02', ...)
    param = re.compile(
        rf"(name:\s*['\"]{name}['\"][^\n]*defaultValue:\s*['\"])([^'\"]*)(['\"])"
    )
    hits = _one(param, text)
    if len(hits) == 1:
        previous = hits[0].group(2)
        return param.sub(rf"\g<1>{value}\3", text, count=1), previous
    # Older jobs keep a single TAG= or BRANCH= line.
    line = re.compile(rf"^(\s*{name}=)(.*)$", re.M)
    hits = _one(line, text)
    if len(hits) != 1:
        return text, None
    previous = hits[0].group(2).strip().strip("'\"")
    return line.sub(rf"\g<1>{value}", text, count=1), previous


def rewrite_release_parameters(config: str, tag: str, branch: str = "") -> tuple[str, str]:
    """Set the image tag, and the branch when the job has one. The previous tag is returned."""
    updated, previous = _replace_assignment(config, "TAG", tag)
    if previous is None:
        raise ValueError("TAG line count is not 1")
    if branch:
        # A job that has not added BRANCH yet still deploys. The build parameter carries the branch.
        branched, _found = _replace_assignment(updated, "BRANCH", branch)
        updated = branched
    if not updated.endswith("\n"):
        updated += "\n"
    return updated, previous
