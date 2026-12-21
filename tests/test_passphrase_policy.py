"""Synthetic data only. No Wi-Fi hardware, authentication attempt or external model."""
from copy import deepcopy
import json
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from jsonschema import ValidationError

from ai_core.decision import assemble, task
from ai_core.egress import validate_capture_egress
from ai_core.input import validate_ai_input
from application.wifi_evidence import workflow
from application.wifi_evidence.library import AssessmentLibrary
from application.wifi_evidence.storage import AssessmentStorage
from collector.connected import ConnectedRequest
from gui.pages.assessment_summary import short_review
from gui.pages.assessment_tables import criterion_rows
from gui.vietnamese import label
from processing.connected import connected_evidence, validate_connected
from processing.passphrase_policy import ACTIONS, CRITERION, TOPIC, check_passphrase
from processing.scoped_assessment import mechanism_ledger
from processing.validate_ai_output import validate_ai_output
from tests.test_connected_partial import verified
from tests.test_scoped_assessment import decision, fixture
from tests.wifi_evidence.fixtures import BSSID, synthetic_row


@pytest.mark.parametrize("value,expected", [
    ("", None), ("0a" * 32, None), ("á" * 11, "below_minimum"),
    ("mẫu-đủ-dài-1", "basic_checks_met"), ("x" * 12, "repeating"),
    ("Q7b" * 5, "repeating"), ("spring-meadow-42", "basic_checks_met"),
])
def test_local_check(value, expected):
    assert check_passphrase(value) == expected


def simulated_session(monkeypatch, tmp_path, value, *, row=None, connection=None):
    def capture(adapter, ap, duration, path, cancel, report):
        path.write_bytes(b"test only")

    def connect(adapter, ap, request, cancel):
        assert request.take_secret() == value
        return verified() if connection is None else deepcopy(connection)

    reader = Mock(version="test", unsupported=[])
    row = row or synthetic_row(pmfc="True", pmfr="True")
    row["wlan.fixed.beacon"] = ["100"]
    reader.read.return_value = [row]
    monkeypatch.setattr(workflow.LiveCapture, "run", staticmethod(capture))
    monkeypatch.setattr(workflow, "connect_usb", connect)
    monkeypatch.setattr("application.wifi_evidence.service.PcapReader", lambda: reader)
    monkeypatch.setattr(workflow, "is_configured", lambda: False)
    ap = SimpleNamespace(bssid=BSSID, ssid="Wi-Fi mẫu", interface_id="wlxfixture",
                         metadata={"frequency_mhz": 2412, "channel": 1})
    req = ConnectedRequest(value)
    result = workflow.assess({"bus": "USB", "id": ap.interface_id}, ap, Event(),
                             lambda _: None, root=tmp_path, connected_request=req)
    assert not req.secret
    return result["folder"]


@pytest.mark.parametrize("value,check", [
    ("demo-987", "below_minimum"), ("abcd" * 5, "repeating"),
    ("offline-example-345", "basic_checks_met"),
])
def test_verified_policy_reaches_ai_and_history_without_secret(monkeypatch, tmp_path, caplog, value, check):
    folder = simulated_session(monkeypatch, tmp_path, value)
    payload = json.loads((folder / "ai_input.json").read_text())
    evidence = payload["evidence"]
    validate_ai_input(payload, require_context=True)
    validate_capture_egress(evidence)
    prompt, spec = task(**payload)
    assert prompt["credential_review"]["check"] == check
    assert TOPIC in prompt["knowledge"] and "credential_action" in spec["required"]
    assert value not in json.dumps(prompt) and "connected-link" not in json.dumps(prompt["evidence"])
    assert "passphrase_check" not in json.dumps(prompt["evidence"])
    choice = decision(payload, "protected_link")
    with pytest.raises(ValidationError):
        assemble(**payload, decision=choice, model="test")
    choice["credential_action"] = ACTIONS[check][0]
    report = assemble(**payload, decision=choice, model="test")
    validate_ai_output(report, **payload)
    entry = next(r for r in report["criteria"] if r["criterion"] == CRITERION)
    assert entry["evidence_refs"] == ["connected-link"] and entry["knowledge_refs"] == [TOPIC]
    assert "connected-link" not in report["scenario"]["evidence_refs"]
    assert report["overall_risk"] == "LOW" and report["configuration"] == "GOOD"
    assert entry["status"] == ("GOOD" if check == "basic_checks_met" else "NEEDS_IMPROVEMENT")
    assert label(choice["credential_action"]) != choice["credential_action"]
    assert report["recommendations"][0] == choice["credential_action"]
    monkeypatch.setattr(workflow, "is_configured", lambda: True)
    monkeypatch.setattr(workflow, "get_analyzer", lambda: Mock(analyze=Mock(return_value=report)))
    assert workflow.analyze_saved(folder) == "AI analysis completed"
    stored = AssessmentLibrary(AssessmentStorage(tmp_path / "config")).assessment(folder)
    assert stored["report"] == report
    assert value not in caplog.text and all(value not in p.read_text() for p in folder.glob("*.json"))
    rows = criterion_rows(stored["report"])
    assert sum(row[0] == "Mật khẩu Wi-Fi" for row in rows) == 1
    summary = str(short_review(report, report, evidence, ""))
    assert "Mật khẩu Wi-Fi" in summary and "Chưa kiểm tra độ mạnh" not in summary
    bad = deepcopy(report)
    bad["decision"]["credential_action"] = "unverified"
    with pytest.raises(ValidationError):
        validate_ai_output(bad, **payload)
    evidence["connected"]["connected_security"]["passphrase_check"] = "untrusted"
    with pytest.raises(ValidationError):
        validate_capture_egress(evidence)


def test_passive_open_and_legacy_records_do_not_create_credential_claims():
    for case in ("open", "owe", "wpa2_ccmp", "sae"):
        payload = fixture(case)
        prompt, spec = task(**payload)
        assert "credential_review" not in prompt and "credential_action" not in spec["properties"]
    legacy = connected_evidence(verified())["projection"]
    assert all(r["criterion"] != CRITERION for r in mechanism_ledger({"connected": legacy})["criteria"])
    for field, value in (("protocol", "Open"), ("akm", None), ("authentication", "unknown"), ("bssid_verified", False)):
        connection = deepcopy(legacy)
        connection["connected_security"].update(passphrase_check="repeating", **{field: value})
        with pytest.raises(ValueError):
            validate_connected(connection)
    partial = deepcopy(legacy)
    partial.update(status="incomplete", outcome="ip_configuration_unconfirmed")
    partial["connected_security"]["passphrase_check"] = "basic_checks_met"
    with pytest.raises(ValueError):
        validate_connected(partial)


def test_verified_session_without_beacons_only_displays_local_check():
    connection = connected_evidence(dict(verified(), passphrase_check="below_minimum"))["projection"]
    evidence = {"connected": connection}
    ledger = mechanism_ledger(evidence)
    assert ledger["coverage"] == "INSUFFICIENT" and not ledger["eligible"]
    assert "Ngắn hơn 12" in str(short_review(None, ledger, evidence, ""))


@pytest.mark.parametrize("profile_confirmed", [True, False])
def test_akm_missing_does_not_invent_or_discard_verified_profile(profile_confirmed):
    connection = verified()
    connection["link"].update(protocol=None, akm=None)
    connection["personal_profile_verified"] = profile_confirmed
    connection["passphrase_check"] = "below_minimum"
    if not profile_confirmed:
        with pytest.raises(ValueError):
            connected_evidence(connection)
        return
    projection = connected_evidence(connection)["projection"]
    validate_connected(projection)
    link = projection["connected_security"]
    assert link["akm"] is None and link["protocol"] is None
    evidence = dict(fixture("pmf_off")["evidence"], connected=projection)
    ledger = mechanism_ledger(evidence)
    review = short_review(None, ledger, evidence, "")
    assert ("Mật khẩu Wi-Fi", "heading") in review and "Ngắn hơn 12" in str(review)
    assert [r[-1] for r in criterion_rows(ledger, evidence) if r[0] == "Mật khẩu Wi-Fi"] == ["NEEDS_IMPROVEMENT"]
    link["protocol"] = "Open"
    with pytest.raises(ValueError):
        validate_connected(projection)
    link["protocol"] = None
    del link["passphrase_check"]
    with pytest.raises(ValueError):
        validate_connected(projection)


@pytest.mark.parametrize("profile,visible", [("pmf_off", True), ("open", False), ("owe", False)])
def test_saved_personal_session_without_check_has_only_a_display_placeholder(profile, visible):
    old = verified()
    old["link"].update(protocol=None, akm=None)
    evidence = dict(fixture(profile)["evidence"], connected=connected_evidence(old)["projection"])
    ledger = mechanism_ledger(evidence)
    before = deepcopy((evidence, ledger))
    rows = criterion_rows(ledger, evidence)
    review = short_review(None, ledger, evidence, "")
    assert [r[-1] for r in rows if r[0] == "Mật khẩu Wi-Fi"] == (["UNKNOWN"] if visible else [])
    assert (("Mật khẩu Wi-Fi", "heading") in review) == visible
    if visible:
        assert "Chưa đánh giá." in str(review)
        assert "Ngắn hơn 12" not in str(review)
    assert (evidence, ledger) == before
