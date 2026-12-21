"""Read the same short conclusion for new and stored assessments without rescoring."""
from copy import deepcopy

import pytest

from ai_core.decision import assemble
from application.wifi_evidence.library import risk_reference
from gui.pages.assessment_summary import key_facts, short_review
from gui.vietnamese import label
from processing.scoped_assessment import ABSTAIN, mechanism_ledger
from tests.test_scoped_assessment import EXPECT, decision, fixture


def review(case, *, defer=False):
    payload = fixture(case)
    evidence = payload["evidence"]
    scenario = "unresolved" if defer else EXPECT[case][1]
    report = assemble(**payload, decision=decision(payload, scenario), model="synthetic-test")
    ledger = mechanism_ledger(evidence)
    before = deepcopy((report, ledger, evidence))
    ref = risk_reference(report, ledger, evidence, {})
    parts = short_review(report, ledger, evidence, "", reference=ref)
    assert (report, ledger, evidence) == before
    return parts, dict(key_facts(ledger, evidence))


@pytest.mark.parametrize("case", EXPECT)
def test_each_rating_has_its_own_reason_before_the_link_action(case):
    parts, facts = review(case)
    grade, _, level = EXPECT[case]
    assert parts[0] == ("Tiêu chí đánh giá", "heading")
    section = parts[parts.index(("Kết luận", "heading")) + 1:]
    assert "WPS" not in str(section) and "WPS" not in facts
    assert all("WPS" not in text for text, _ in parts)
    titles = [f"Mức bảo vệ Wi-Fi · {label(grade)}."] if grade != "UNKNOWN" else []
    titles.append("Chưa xếp mức rủi ro." if level == ABSTAIN else f"Rủi ro liên kết {label(level).lower()}.")
    reasons = []
    for title in titles:
        assert section.pop(0) == (title, "verdict")
        why, tag = section.pop(0)
        assert tag == "body" and why and why not in reasons
        reasons.append(why)
    assert not section or (len(section) == 1 and section[0][1] == "advice")


@pytest.mark.parametrize("case,configuration,impact", [
    ("sae", ("WPA3", "SAE", "CCMP", "bắt buộc dùng PMF"), "khó đọc hoặc sửa"),
    ("transition", ("WPA3", "WPA2", "CCMP", "tùy chọn"), "khó đọc hoặc sửa"),
    ("wpa2_ccmp", ("WPA2", "CCMP", "hỗ trợ PMF"), "khó đọc hoặc sửa"),
    ("pmf_off", ("WPA2", "CCMP", "chưa hỗ trợ PMF"), "gián đoạn"),
    ("pmf_mismatch", ("WPA3", "chưa bắt buộc"), "không kết nối được"),
    ("mixed", ("WPA1", "lỗi thời"), "khi thiết bị chọn WPA1"),
    ("wpa_tkip", ("WPA1", "TKIP", "lỗi thời"), "sửa trái phép"),
    ("wep", ("WEP40", "lỗi thời"), "sửa trái phép"),
    ("open", ("không cần xác thực", "không mã hóa"), "đọc nội dung"),
    ("owe", ("OWE", "không xác thực"), "cần biết"),
])
def test_protection_names_the_observed_mechanism_and_risk_explains_consequences(case, configuration, impact):
    parts, _ = review(case)
    section = parts[parts.index(("Kết luận", "heading")) + 1:]
    assert all(term in section[1][0] for term in configuration)
    assert impact.casefold() in section[3][0].casefold()


@pytest.mark.parametrize("case,impact,action", [
    ("pmf_off", "ngắt kết nối", "PMF tùy chọn"),
    ("mixed", "khi thiết bị chọn WPA1", "tắt chế độ cũ"),
    ("wpa_tkip", "lỗi thời", "WPA2 với CCMP"),
    ("pmf_mismatch", "WPA3 yêu cầu PMF", "chế độ bắt buộc"),
])
def test_rule_fallback_and_model_show_the_same_impact_and_one_action(case, impact, action):
    normal, _ = review(case)
    fallback, _ = review(case, defer=True)
    for parts in (normal, fallback):
        text = "\n".join(line for line, _ in parts)
        assert text.count(impact) == text.count(action) == 1
        assert text.index("Kết luận") < text.index(impact) < text.index(action)
    start = next(i for i, (_, tag) in enumerate(normal) if tag == "verdict")
    assert normal[start:] == fallback[start:]


def test_passed_checks_are_grouped_and_raw_values_are_only_in_sidebar():
    parts, facts = review("wpa2_ccmp")
    text = "\n".join(line for line, _ in parts)
    assert "Chuẩn bảo mật, mã hóa và xác thực" in text
    assert all(value in facts.values() and value not in text for value in ("CCMP-128", "PSK", "WPA2-Personal"))


def test_unreadable_fields_are_grouped_without_assuming_a_weak_configuration():
    parts, _ = review("missing")
    text = "\n".join(line for line, _ in parts)
    assert text.count("Chưa xác minh") == 1
    assert "quét lại" in text and "bật PMF" not in text
    assert "Không đạt" not in text and "Cần cải thiện" not in text


def test_missing_pmf_capability_is_named_once_even_with_capture_quality():
    from application.wifi_evidence.service import WifiEvidenceService
    from tests.wifi_evidence.fixtures import BSSID, synthetic_assessment, synthetic_row

    row = synthetic_row()
    row["wlan.fixed.beacon"] = ["100"]
    del row["wlan.rsn.capabilities.mfpc"]
    data = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)
    quality = data["full"]["extensions"]["evidence_quality"]
    payload = dict(evidence=data["compact"], knowledge=data["knowledge"])
    report = assemble(**payload, decision=decision(payload, "unresolved"), model="synthetic-test")
    parts = short_review(report, report, data["compact"], "", quality=quality)
    text = "\n".join(line for line, _ in parts)
    assert text.count("PMF") == 1 and "Chưa xác minh" in text
    assert "không hỗ trợ" not in text and "bật PMF" not in text
    assert "Chưa xếp mức rủi ro" in text and "quét lại" in text


@pytest.mark.parametrize("partial", [False, True])
def test_group_cipher_risk_is_limited_to_group_traffic_in_both_rating_paths(partial):
    from ai_core.decision import grounded_alternatives
    from application.wifi_evidence.service import WifiEvidenceService
    from tests.wifi_evidence.fixtures import BSSID, synthetic_assessment, synthetic_row

    row = synthetic_row(pmfc="True")
    row["wlan.rsn.gcs.type"] = ["2"]
    if not partial:
        row["wlan.fixed.beacon"] = ["100"]
    data = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)
    evidence, quality = data["compact"], data["full"]["extensions"]["evidence_quality"]
    payload = dict(evidence=evidence, knowledge=data["knowledge"])
    ledger = mechanism_ledger(evidence)
    case = "unresolved" if partial else "legacy_group"
    choice = dict(decision(payload, case), synthesis=grounded_alternatives(ledger, case)[0])
    report = assemble(**payload, decision=choice, model="test")
    ref = risk_reference(report, ledger, evidence, quality)
    assert bool(ref) == partial
    parts = short_review(report, ledger, evidence, "", reference=ref, quality=quality)
    assert "TKIP" in parts[parts.index(("Mức bảo vệ Wi-Fi · Kém.", "verdict")) + 1][0]
    risk = parts[parts.index(("Rủi ro liên kết trung bình.", "verdict")) + 1][0]
    assert "theo nhóm" in risk and "dữ liệu riêng" in risk


def test_gcmp_is_explained_even_before_the_risk_report_exists():
    from application.wifi_evidence.service import WifiEvidenceService
    from tests.wifi_evidence.fixtures import BSSID, synthetic_assessment, synthetic_row

    row = synthetic_row(pmfc="True", cipher="8")
    row["wlan.fixed.beacon"] = ["100"]
    evidence = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)["compact"]
    parts = short_review(None, mechanism_ledger(evidence), evidence, "")
    why = parts[parts.index(("Mức bảo vệ Wi-Fi · Tốt.", "verdict")) + 1][0]
    assert "GCMP" in why and "CCMP" not in why
    assert ("Chưa xếp mức rủi ro.", "verdict") in parts
