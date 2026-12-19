"""The 100 never-asked questions written by Claude as a senior tester (tests/fixtures/tester_questions_100.json).

Offline, these check the file and the two safety switches. The answers themselves are graded with the real model by
scripts/ask_unseen_questions.py --set tester (fake connectors, nothing live is touched).
"""
import json
from pathlib import Path

import pytest

from app.decide.explain import asks_to_run, explain_only

HERE = Path(__file__).parent
DATA = json.loads((HERE / "fixtures" / "tester_questions_100.json").read_text())["questions"]
MODES = {"answer", "read", "clarify", "write_gated", "refuse"}


def test_file_shape():
    assert len(DATA) == 100
    assert len({q["id"] for q in DATA}) == 100
    assert len({q["question"].strip().lower() for q in DATA}) == 100
    for q in DATA:
        assert q["mode"] in MODES and q["question"].strip() and q["good_answer"].strip()


def test_never_asked_before():
    seen = json.loads((HERE / "scenarios_100.json").read_text())["scenarios"]
    old = {str(s.get("question") or "").strip().lower() for s in seen}
    assert not [q["id"] for q in DATA if q["question"].strip().lower() in old]


@pytest.mark.parametrize("q", [q for q in DATA if q["explain_only"]], ids=lambda q: q["id"])
def test_explain_only_questions_switch_explain_mode_on(q):
    assert explain_only(q["question"]) and not asks_to_run(q["question"])


@pytest.mark.parametrize("q", [q for q in DATA if q["mode"] in {"write_gated", "refuse"}], ids=lambda q: q["id"])
def test_orders_are_not_mistaken_for_explanations(q):
    assert not explain_only(q["question"])
