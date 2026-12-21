"""Localization must preserve the validated model response and technical identifiers."""
from copy import deepcopy
import json
from pathlib import Path

import pytest
from ai_core.decision import assemble
from gui.vietnamese import SCENARIOS, TOPICS, knowledge_parts, label, localized_scenario, observation
from processing.scoped_assessment import CASES
from tests.test_scoped_assessment import EXPECT, decision, fixture


def test_translation_coverage():
    index = Path(__file__).resolve().parents[1] / "knowledge_base/index.json"
    assert set(TOPICS) == {i["id"] for i in json.loads(index.read_text())["knowledge"]}
    assert set(SCENARIOS) == set(CASES)
    assert label("NOT_ASSESSED") != label("INSUFFICIENT_EVIDENCE")
    assert label("HIGH") == "Cao" and label("Medium") == "Trung bình"
    assert label("UNKNOWN") != label(False)
    assert observation("capable=false, required=unknown") == "Hỗ trợ PMF · không     Bắt buộc dùng PMF · chưa rõ"


@pytest.mark.parametrize("case", EXPECT)
def test_localized_scenario_keeps_original_report(case):
    payload = fixture(case)
    _, key, _ = EXPECT[case]
    report = assemble(**payload, decision=decision(payload, key), model="synthetic-test")
    before = deepcopy(report)
    assert len(localized_scenario(report)) == 4
    assert all(label(v) != v for v in report["recommendations"] + report["limitations"] + report["unknown_information"])
    assert all(label(report[k]) != report[k] for k in ("overall_risk", "configuration", "coverage"))
    assert "assessment.risk_uncertainty" in str(knowledge_parts(payload["knowledge"]))
    assert report == before


@pytest.mark.parametrize("case,expected,reason", [
    ("pmf_off", "Trung bình", "không hỗ trợ PMF"),
    ("mixed", "Trung bình", "chọn chế độ cũ"),
    ("open", "Cao", "dữ liệu nhạy cảm"),
    ("owe", "—", "OWE"),
    ("missing", "—", "Chưa xác minh được"),
    ("conflict", "—", "mâu thuẫn"),
])
def test_risk_reference_is_conditional_and_preserves_ai_decision(case, expected, reason):
    from application.wifi_evidence.library import risk_reference
    from gui.pages.assessment_summary import risk_explanation
    from gui.vietnamese import risk_label
    from processing.scoped_assessment import ABSTAIN, mechanism_ledger

    payload = fixture(case)
    evidence = payload["evidence"]
    ledger = mechanism_ledger(evidence)
    report = assemble(**payload, decision=decision(payload, "unresolved"), model="synthetic-test")
    before = deepcopy(report)
    reference = risk_reference(report, ledger, evidence, {})
    assert risk_label(reference.level if reference else report["overall_risk"]) == expected
    assert reason in risk_explanation(report, evidence, reference)
    assert report == before and report["overall_risk"] == ABSTAIN
    assert risk_reference(None, ledger, evidence, {}) is None
    if reference:
        assert risk_reference(report, dict(ledger, coverage="PARTIAL"), evidence, {}) is None
        assert risk_reference(report, dict(ledger, eligible=[reference.scenario, "pmf_gap"]), evidence, {}) is None
        rated = assemble(**payload, decision=decision(payload, reference.scenario), model="synthetic-test")
        assert risk_reference(rated, ledger, evidence, {}) is None
        assert risk_explanation(rated, evidence) == ""
