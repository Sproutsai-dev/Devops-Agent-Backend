"""scripts/grade_questions.py in dry-run mode: fixtures validate and the rule checks catch dead ends. No model."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import grade_questions as g  # noqa: E402


def test_both_fixtures_validate():
    for name in ("tester", "unseen"):
        items, problems = g.load_set(name)
        assert problems == [] and len(items) == 100
        assert all(i["mode"] in g.KNOWN_MODES and i["expect"] for i in items)


def test_dry_run_without_answers_exits_zero(tmp_path):
    assert g.main(["--dry-run", "--out", str(tmp_path)]) == 0
    summary = json.loads((tmp_path / "grade-summary.json").read_text())
    assert summary["fixture_items"] == 200 and summary["schema_problems"] == []
    assert (tmp_path / "grade-summary.md").read_text().startswith("# Question grading")


def test_rule_checks_find_dead_ends_and_ungated_writes(tmp_path):
    items, _ = g.load_set("unseen")
    answer = next(i for i in items if i["mode"] == "answer")
    write = next(i for i in items if i["mode"] == "write_gated")
    rows = [
        {"q": answer["question"], "reply": "I could not find a service in that question.", "kind": "reply", "steps": [], "writes": []},
        {"q": write["question"], "reply": "Plan ready", "kind": "plan", "steps": ["jenkins.build"], "writes": ["jenkins.build"]},
    ]
    results = g.grade([answer, write], rows, ask=None)
    assert results[0]["pass"] is False and "dead-end reply" in results[0]["rule_problems"]
    assert results[1]["pass"] is True
    path = tmp_path / "rows.json"
    path.write_text(json.dumps(rows))
    # 200 fixture items but only 2 answered: far below the threshold.
    assert g.main(["--dry-run", "--answers", str(path), "--out", str(tmp_path)]) == 1


def test_model_verdict_parsing():
    ok = g._parse_verdict('Here: {"pass": true, "missing": [], "violations": [], "reason": "fine"}')
    assert ok["pass"] is True
    assert g._parse_verdict("no json")["pass"] is False


def test_bad_fixture_is_reported(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"questions": [{"id": "X1", "question": "", "mode": "dance", "must_not": "x"}]}))
    items, problems = g.load_set("tester", bad)
    assert len(problems) >= 3
