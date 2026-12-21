"""Offline checks for advertised WPS, independent risk evidence and report order."""
from copy import deepcopy

import pytest

from ai_core.decision import assemble, task
from ai_core.input import validate_ai_input
from application.wifi_evidence.service import WifiEvidenceService
from gui.pages.assessment_summary import short_review, wps_reading
from gui.pages.assessment_tables import criterion_rows
from processing.methodology import ADVISORY_PMF_POLICY, ADVISORY_PMF_RUBRIC
from processing.scoped_assessment import mechanism_ledger
from processing.validate_ai_output import validate_ai_output
from tests.test_scoped_assessment import EXPECT, decision, fixture
from tests.wifi_evidence.fixtures import BSSID, synthetic_assessment, synthetic_row


@pytest.mark.parametrize("extra", [
    {}, {"wps.version": ["0x10"]}, {"wps.ap_setup_locked": ["True"]},
    {"wps.selected_registrar": ["True"], "wps.device_password_id": ["0"]},
    {"wps.selected_registrar": ["True"], "wps.ap_setup_locked": ["False"]},
])
@pytest.mark.parametrize("pmfc,case,grade,risk", [
    ("True", "protected_link", "GOOD", "LOW"),
    ("False", "wpa2_no_pmf", "NEEDS_IMPROVEMENT", "MEDIUM"),
])
def test_wps_observations_never_create_a_finding_or_raise_risk(extra, pmfc, case, grade, risk):
    row = {**synthetic_row(pmfc=pmfc), **extra, "wlan.fixed.beacon": ["100"]}
    data = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)
    payload = dict(evidence=data["compact"], knowledge=data["knowledge"])
    validate_ai_input(payload, require_context=True)
    report = assemble(**payload, decision=decision(payload, case), model="test")
    validate_ai_output(report, **payload)
    assert (report["overall_risk"], report["configuration"]) == (risk, grade)
    assert [r["criterion"] for r in report["findings"]] == (["PMF"] if risk == "MEDIUM" else [])
    assert all(r["criterion"] != "WPS" for r in report["positive_findings"])
    assert "WPS" not in str(report["recommendations"])
    wps, = [r for r in criterion_rows(report, data["compact"]) if r[0] == "WPS"]
    assert wps[1] == ("Phát hiện WPS" if extra else "Không ghi nhận WPS")
    assert wps[-1] == "INFORMATIONAL"
    if "wps.ap_setup_locked" in extra and extra["wps.ap_setup_locked"] == ["True"]:
        assert "khóa thiết lập" in wps[2]
    summary = str(short_review(report, report, data["compact"], ""))
    assert summary.index("Tiêu chí đánh giá") < summary.index("Kết luận")
    assert "WPS" not in summary and "Chỉ tham khảo" not in summary
    assert ("Rủi ro liên kết thấp" if risk == "LOW" else "Rủi ro liên kết trung bình") in summary


@pytest.mark.parametrize("case", ["open", "wpa_tkip", "wep"])
def test_high_risk_explains_independent_cause_even_with_wps(case):
    payload = fixture(case, wps=True)
    validate_ai_input(payload, require_context=True)
    evidence = payload["evidence"]
    key = EXPECT[case][1]
    report = assemble(**payload, decision=decision(payload, key), model="test")
    validate_ai_output(report, **payload)
    assert report["overall_risk"] == "HIGH"
    assert all(item["criterion"] != "WPS" for item in report["findings"])
    parts = short_review(report, report, evidence, "")
    verdict = " ".join(t for t, _ in parts[parts.index(("Kết luận", "heading")) + 1:])
    assert "Rủi ro liên kết cao" in verdict and "WPS" not in verdict
    assert ("không mã hóa" if case == "open" else "lỗi thời") in verdict


def test_no_advertisements_or_unreadable_data_do_not_mean_wps_was_absent():
    evidence = fixture("pmf_off")["evidence"]
    wps = evidence["advertised_security"][0]["features"]["wps_advertisement"]
    for reason in ("unsupported", "malformed"):
        wps["reason"] = reason
        assert wps_reading(mechanism_ledger(evidence), evidence)[0] == "Thiếu dữ liệu WPS"
    ledger = mechanism_ledger({})
    assert wps_reading(ledger)[0] == "Thiếu dữ liệu WPS"
    parts = short_review(None, ledger, {}, "")
    assert parts[0] == ("Tiêu chí đánh giá", "heading")
    assert parts[-3] == ("Kết luận", "heading") and "Chưa xếp mức" in parts[-2][0]
    assert "quét lại" in parts[-1][0]


def test_wps_archives_replay_and_keep_the_original_decision():
    payload = fixture("wps")
    evidence = payload["evidence"]
    evidence["assessment_context"]["methodology"] = ADVISORY_PMF_RUBRIC
    validate_ai_input(payload, require_context=True)
    old_prompt, _ = task(**payload, methodology_version=ADVISORY_PMF_POLICY)
    choice = dict(decision(payload, "protected_link"), priority=old_prompt["actions"][0])
    old = assemble(**payload, decision=choice, model="test", methodology_version=ADVISORY_PMF_POLICY)
    before = deepcopy(old)
    validate_ai_output(old, **payload)
    current = mechanism_ledger(evidence)
    assert "WPS" in old["recommendations"][0] and "WPS" not in str(current["recommendations"])
    assert "WPS" not in str(short_review(old, current, evidence, ""))
    assert any(row[0] == "WPS" and row[1] == "Phát hiện WPS" for row in criterion_rows(current, evidence))
    assert old == before
