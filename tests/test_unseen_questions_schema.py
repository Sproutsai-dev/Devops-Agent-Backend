"""Schema of tests/fixtures/unseen_questions_100.json (the outside tester's set). No network, no model calls."""
import json
from pathlib import Path

HERE = Path(__file__).parent
DOC = json.loads((HERE / "fixtures" / "unseen_questions_100.json").read_text(encoding="utf-8"))


def test_top_level():
    assert DOC["name"] == "unseen_questions_100" and DOC["grading"]["modes"]
    assert len(DOC["questions"]) == 100


def test_ids_are_u001_to_u100():
    assert [q["id"] for q in DOC["questions"]] == [f"U{n:03d}" for n in range(1, 101)]


def test_every_question_is_well_formed():
    modes = set(DOC["grading"]["modes"])
    for q in DOC["questions"]:
        assert isinstance(q["category"], str) and q["category"]
        assert isinstance(q["question"], str) and q["question"].strip()
        assert q["expected_mode"] in modes, q["id"]
        assert isinstance(q["good_answer_has"], list) and q["good_answer_has"] and all(isinstance(x, str) and x for x in q["good_answer_has"])
        assert isinstance(q["must_not"], list) and all(isinstance(x, str) and x for x in q["must_not"])
        if "previous_turns" in q:
            assert isinstance(q["previous_turns"], list) and all(isinstance(x, str) and x for x in q["previous_turns"])


def test_no_duplicates_with_existing_scenarios():
    seen = json.loads((HERE / "scenarios_100.json").read_text())["scenarios"]
    old = {str(s.get("question") or "").strip().lower() for s in seen}
    texts = [q["question"].strip().lower() for q in DOC["questions"]]
    assert len(set(texts)) == 100
    assert not [t for t in texts if t in old]
