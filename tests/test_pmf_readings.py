"""Offline PMF checks for router advertisements and verified USB sessions."""
import pytest

from ai_core.decision import assemble, task
from ai_core.input import validate_ai_input
from application.wifi_evidence.library import risk_reference
from application.wifi_evidence.service import WifiEvidenceService
from collector.security import extract
from gui.pages.assessment_summary import short_review, usb_pmf, usb_summary, verified_usb_link
from gui.pages.assessment_tables import criterion_rows
from processing.connected import connected_evidence
from processing.methodology import (CAPABILITY_POLICY, CAPABILITY_RUBRIC, POLICY, PREVIOUS_POLICY,
                                    PREVIOUS_RUBRIC, WPS_POLICY, WPS_RUBRIC)
from processing.scoped_assessment import mechanism_ledger
from processing.technical_rules import technical_rules
from processing.validate_ai_output import validate_ai_output
from tests.test_connected_partial import verified
from tests.test_scoped_assessment import decision, fixture
from tests.wifi_evidence.fixtures import BSSID, synthetic_assessment, synthetic_row


CAPS = "wlan.rsn.capabilities"


def raw_capabilities(word):
    row = synthetic_row()
    del row[CAPS + ".mfpc"], row[CAPS + ".mfpr"]
    row[CAPS] = [word]
    return row


@pytest.mark.parametrize("word,capable,required,grade", [
    ("0x0000", False, False, "NEEDS_IMPROVEMENT"),
    ("0x008c", True, False, "GOOD"),
    ("0x00cc", True, True, "GOOD"),
    ("0x0040", False, True, "UNKNOWN"),
])
def test_unpacked_pmf_bits_reach_wpa2_report_without_usb(word, capable, required, grade):
    row = raw_capabilities(word)
    features = extract(row, unsupported=[CAPS + ".mfpc", CAPS + ".mfpr"])
    for name, bit in (("pmf_capable", capable), ("pmf_required", required)):
        assert features[name] == {"status": "known", "value": bit, "fields": [CAPS]}
    evidence = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)["compact"]
    ledger = mechanism_ledger(evidence)
    rows = {r[0]: r for r in criterion_rows(ledger, evidence)}
    assert rows["PMF của router"][-1] == grade
    assert "PMF của phiên USB" not in rows


@pytest.mark.parametrize("changed", [
    {CAPS: []}, {CAPS: ["0x10000"]}, {CAPS: ["0xc0", "0x00"]}, {CAPS: ["-1"]},
    {"wlan.rsn.version": ["2"]}, {"wlan.rsn.version": ["1", "1"]},
    {"frame.cap_len": ["70"]}, {"_ws.malformed": ["1"]},
])
def test_unreliable_capabilities_do_not_supply_missing_bits(changed):
    features = extract({**raw_capabilities("0xc0"), **changed})
    for name in ("pmf_capable", "pmf_required"):
        assert features[name]["status"] == "unknown"
        assert features[name]["value"] is None


def test_conflicting_explicit_bit_is_not_overwritten_by_capabilities():
    row = raw_capabilities("0xc0")
    row[CAPS + ".mfpr"] = ["False"]
    features = extract(row)
    assert features["pmf_capable"]["value"] is True
    assert features["pmf_required"]["value"] is None
    assert features["pmf_required"]["reason"] == "malformed"
    evidence = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)["compact"]
    assert next(row for row in mechanism_ledger(evidence)["criteria"] if row["criterion"] == "PMF")["status"] == "UNKNOWN"


@pytest.mark.parametrize("pmf,reading", [(True, "Đang dùng"), (False, "Không dùng"), (None, "Chưa xác minh")])
def test_driver_reading_is_independent_of_restricted_akm_and_cipher(pmf, reading):
    raw = verified()
    raw["link"].update(akm=None, protocol=None, cipher=None, pmf=pmf)
    evidence = dict(fixture("transition")["evidence"], connected=connected_evidence(raw)["projection"])
    rows = {r[0]: r for r in criterion_rows(mechanism_ledger(evidence), evidence)}
    assert rows["PMF của router"][-1] == "GOOD"
    assert "PMF của phiên USB" not in rows
    assert usb_pmf(verified_usb_link(evidence)) == reading
    assert "Xác thực và mã hóa USB" not in rows
    summary = str(usb_summary(evidence))
    assert "Ubuntu giới hạn" not in summary
    assert "PMF" not in summary and "Cần cải thiện" not in summary


def test_wrong_ap_never_gets_a_usb_pass():
    raw = verified()
    raw["link"]["pmf"] = True
    evidence = dict(fixture("wpa2_ccmp")["evidence"], connected=connected_evidence(raw)["projection"])
    evidence["connected"]["connected_security"]["bssid_verified"] = False
    assert "PMF của phiên USB" not in {r[0] for r in criterion_rows(mechanism_ledger(evidence), evidence)}
    assert not usb_summary(evidence)


@pytest.mark.parametrize("akm", ["1", "2"])
@pytest.mark.parametrize("cipher", ["4", "8", "9", "10"])
@pytest.mark.parametrize("flags,grade,pmf_state", [
    (("False", "False"), "NEEDS_IMPROVEMENT", "NEEDS_IMPROVEMENT"),
    (("True", "False"), "GOOD", "GOOD"),
    (("True", "True"), "GOOD", "GOOD"),
    (("True", None), "GOOD", "GOOD"),
    ((None, "False"), "UNKNOWN", "UNKNOWN"),
    ((None, None), "UNKNOWN", "UNKNOWN"),
])
def test_wpa2_grades_and_risk_depend_on_confirmed_router_capability(akm, cipher, flags, grade, pmf_state):
    row = synthetic_row(akm=akm, cipher=cipher)
    row["wlan.fixed.beacon"] = ["100"]
    for suffix, flag in zip((".mfpc", ".mfpr"), flags):
        if flag is None:
            del row[CAPS + suffix]
        else:
            row[CAPS + suffix] = [flag]
    data = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)
    evidence = data["compact"]
    payload = dict(evidence=evidence, knowledge=data["knowledge"])
    validate_ai_input(payload, require_context=True)
    assert not any(c["rule_id"] == "pmf.wpa2_hardening" for c in evidence["assessment_context"]["technical_checks"])
    ledger = mechanism_ledger(evidence)
    missing = grade == "UNKNOWN"
    unsupported = grade == "NEEDS_IMPROVEMENT"
    scenario = "wpa2_no_pmf" if unsupported else "protected_link"
    assert evidence["assessment_context"]["evidence_quality"] == ("PARTIAL_EVIDENCE" if missing else "EVIDENCE_READY")
    assert ledger["configuration"] == grade
    assert ledger["coverage"] == ("PARTIAL" if grade == "UNKNOWN" else "SUFFICIENT")
    assert ledger["eligible"] == ([] if missing else [scenario])
    prompt, _ = task(**payload)
    assert any(r["criterion"] == "PMF" for r in prompt["evidence"])
    assert ("PMF" in str(prompt["actions"])) == (grade == "NEEDS_IMPROVEMENT")
    report = assemble(**payload, decision=decision(payload, "unresolved" if missing else scenario), model="test")
    validate_ai_output(report, **payload)
    assert report["overall_risk"] == ("INSUFFICIENT_EVIDENCE" if missing else "MEDIUM" if unsupported else "LOW")
    assert report["methodology_version"] == POLICY
    assert [r["criterion"] for r in report["findings"]] == (["PMF"] if unsupported else [])
    assert any(r["criterion"] == "PMF" for r in report["positive_findings"]) == (pmf_state == "GOOD")
    summary = str(short_review(report, ledger, evidence, ""))
    assert ("Router không quảng bá PMF" if unsupported else "PMF của router") in summary
    if grade == "UNKNOWN":
        assert "Chưa xác minh" in summary and "Không quảng bá PMF" not in summary
    assert next(r[-1] for r in criterion_rows(ledger, evidence) if r[0] == "PMF của router") == pmf_state


def test_missing_mandatory_wpa3_bits_do_not_get_a_pass():
    row = synthetic_row(akm="8")
    row["wlan.fixed.beacon"] = ["100"]
    del row[CAPS + ".mfpc"], row[CAPS + ".mfpr"]
    data = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)
    ledger = mechanism_ledger(data["compact"])
    assert ledger["configuration"] == "UNKNOWN" and ledger["coverage"] == "PARTIAL"
    assert not ledger["eligible"]


def test_old_wpa2_report_remains_verifiable_but_new_display_uses_capability():
    payload = fixture("pmf_off")
    evidence = payload["evidence"]
    evidence["assessment_context"]["methodology"] = PREVIOUS_RUBRIC
    evidence["assessment_context"]["technical_checks"] = technical_rules(evidence, methodology_version=PREVIOUS_POLICY)
    validate_ai_input(payload, require_context=True)
    prompt, _ = task(**payload, methodology_version=PREVIOUS_POLICY)
    choice = dict(decision(payload, "protected_link"), priority=prompt["actions"][0])
    old = assemble(**payload, decision=choice, model="test", methodology_version=PREVIOUS_POLICY)
    validate_ai_output(old, **payload)
    assert old["configuration"] == "NEEDS_IMPROVEMENT" and "PMF" in old["recommendations"][0]
    current = mechanism_ledger(evidence)
    assert current["configuration"] == "NEEDS_IMPROVEMENT" and "PMF" in str(current["recommendations"])
    assert "Router không quảng bá PMF" in str(short_review(old, current, evidence, ""))
    with pytest.raises(ValueError):
        validate_ai_output(dict(old, configuration="GOOD"), **payload)


@pytest.mark.parametrize("case,old_grade,new_grade", [
    ("pmf_off", "GOOD", "NEEDS_IMPROVEMENT"), ("wps", "GOOD", "GOOD"),
    ("transition", "NEEDS_IMPROVEMENT", "GOOD"), ("sae", "GOOD", "EXCELLENT"),
])
def test_22_archives_replay_without_rewriting_saved_grades(case, old_grade, new_grade):
    payload = fixture(case)
    evidence = payload["evidence"]
    evidence["assessment_context"]["methodology"] = WPS_RUBRIC
    validate_ai_input(payload, require_context=True)
    prompt, _ = task(**payload, methodology_version=WPS_POLICY)
    choice = dict(decision(payload, "protected_link"), priority=prompt["actions"][0])
    old = assemble(**payload, decision=choice, model="test", methodology_version=WPS_POLICY)
    validate_ai_output(old, **payload)
    assert mechanism_ledger(evidence)["configuration"] == new_grade
    assert old["configuration"] == old_grade and old["overall_risk"] == "LOW"
    assert next(r for r in old["criteria"] if r["criterion"] == "WPS")["status"] == "INFORMATIONAL"
    with pytest.raises(ValueError):
        validate_ai_output(dict(old, configuration="POOR"), **payload)


@pytest.mark.parametrize("case,old_grade,new_grade", [
    ("pmf_off", "NEEDS_IMPROVEMENT", "NEEDS_IMPROVEMENT"), ("wpa2_ccmp", "FAIR", "GOOD"),
])
def test_23_original_report_retained_and_current_risk_displayed(case, old_grade, new_grade):
    payload = fixture(case)
    evidence = payload["evidence"]
    evidence["assessment_context"]["methodology"] = CAPABILITY_RUBRIC
    validate_ai_input(payload, require_context=True)
    choice = decision(payload, "protected_link")
    old = assemble(**payload, decision=choice, model="test", methodology_version=CAPABILITY_POLICY)
    validate_ai_output(old, **payload)
    ledger = mechanism_ledger(evidence)
    ref = risk_reference(old, ledger, evidence, {})
    assert ledger["configuration"] == new_grade
    if case == "pmf_off":
        assert (ref.level, ref.scenario) == ("MEDIUM", "wpa2_no_pmf")
        result = str(short_review(old, ledger, evidence, "", reference=ref))
        assert "Rủi ro liên kết trung bình" in result and "WPA3" not in result
    else:
        assert ref is None
    assert old["overall_risk"] == "LOW" and old["configuration"] == old_grade
    validate_ai_output(old, **payload)
