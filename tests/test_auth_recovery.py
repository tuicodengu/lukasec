"""Regression tests for auth errors. All connection and capture calls are simulated."""
import json
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ai_core import analyzer
from ai_core.providers.local_qwen import LocalQwenAnalyzer
from application.wifi_evidence import workflow
from application.wifi_evidence.library import AssessmentLibrary
from application.wifi_evidence.storage import AssessmentStorage
from collector.connected import ConnectedRequest
from collector.connected_nm import failed, valid_wpa_psk
from tests.test_assessment_workflow import AP, USB, offline
from tests.test_connected_partial import verified
from tests.wifi_evidence.fixtures import BSSID, synthetic_row


@pytest.mark.parametrize("text,valid", [
    ("", False), ("x" * 7, False), ("x" * 8, True), ("x" * 63, True),
    ("x" * 64, False), ("aB09" * 16, True), ("0" * 65, False),
    ("á" * 4, True), ("á" * 32, False), ("a" * 9 + "\x00", False),
])
def test_psk_shape(text, valid):
    assert valid_wpa_psk(text) is valid


@pytest.mark.parametrize("outcome,allow,expected", [
    ("authentication_unconfirmed", True, True),
    ("authentication_unconfirmed", False, False),
    ("cleanup_unconfirmed", True, False),
    ("bssid_or_channel_mismatch", True, False),
    ("adapter_changed", True, False),
])
def test_passive_after_auth_failure(tmp_path, monkeypatch, outcome, allow, expected):
    def offline(self, adapter, ap, duration, path, cancel, progress):
        path.write_bytes(b"fixture")
        self.restoration_confirmed = True

    monkeypatch.setattr(workflow.LiveCapture, "run", offline)
    connect = Mock(return_value=failed(outcome))
    monkeypatch.setattr(workflow, "connect_usb", connect)
    reader = Mock(version="test", unsupported=[])
    reader.read.return_value = [synthetic_row()]
    monkeypatch.setattr("application.wifi_evidence.service.PcapReader", lambda: reader)
    model = LocalQwenAnalyzer(tmp_path, tmp_path)
    monkeypatch.setattr(analyzer, "_analyzer", model)

    def analyze(evidence, knowledge, **kwargs):
        assert "connected" not in evidence and "connection_attempt" not in evidence
        return dict(schema_version="1.1.0", assessment_id=evidence["assessment_id"],
                    analysis_status="completed", model="mock", overall_risk="INSUFFICIENT_EVIDENCE",
                    evidence_state="INSUFFICIENT", summary="Test", findings=[], positive_findings=[],
                    unknown_information=[], limitations=[], rule_disagreements=[])

    model.analyze = Mock(side_effect=analyze)
    spec = ConnectedRequest("fixture-only-secret", allow_passive_fallback=allow)
    ap = SimpleNamespace(bssid=BSSID, ssid="TestAP", interface_id="wlxfixture",
                         metadata={"frequency_mhz": 2412, "channel": 1})
    def run():
        return workflow.assess({"bus": "USB", "id": ap.interface_id}, ap, threading.Event(),
                               lambda message: None, root=tmp_path, auto_analyze=True, connected_request=spec)
    if not expected:
        with pytest.raises(ValueError, match=outcome):
            run()
        assert not list(tmp_path.rglob("manifest.json"))
        model.analyze.assert_not_called()
    else:
        folder = run()["folder"]
        assert "__Passive__" in folder.name
        record = AssessmentLibrary(AssessmentStorage(tmp_path/"config")).assessment(folder)
        assert record["manifest"]["assessment_mode"] == "Passive"
        assert record["manifest"]["connection_attempt"] == "authentication_unconfirmed"
        assert record["ai_status"] == "AI analysis completed"
        assert "connected" not in record["compact"]
        assert "connected_assessment" not in record["full"]["extensions"]
        model.analyze.assert_called_once()
    connect.assert_called_once()
    assert not spec.secret
    assert all("fixture-only-secret" not in p.read_text() for p in tmp_path.rglob("*.json"))


def test_password_correction_keeps_capture_and_assesses_only_the_verified_input(offline, monkeypatch, tmp_path, caplog):
    spec = ConnectedRequest("short-01", allow_local_authorization=True)
    stages = []
    sequence = []

    def connect(adapter, target, request, cancel):
        assert adapter is USB and target is AP and request is spec
        assert request.allow_local_authorization
        value = request.take_secret()
        sequence.append("connect")
        if len(sequence) == 1:
            assert value == "short-01"
            return failed("authentication_unconfirmed")
        assert value == "fixture-correction-123"
        return verified()

    def submit():
        assert spec.secret == ""
        sequence.append("prompt")
        spec.secret = "fixture-correction-123"
        return True

    monkeypatch.setattr(workflow, "connect_usb", connect)
    result = workflow.assess(USB, AP, threading.Event(), stages.append, root=tmp_path,
                             connected_request=spec, retry_password=submit)
    assert sequence == ["connect", "prompt", "connect"]
    assert stages.count("Preparing Capture") == 1
    assert spec.secret == "" and len(list(tmp_path.rglob("manifest.json"))) == 1
    manifest = json.loads((result["folder"] / "manifest.json").read_text())
    assert manifest["assessment_mode"] == "Connected" and "connection_attempt" not in manifest
    assert result["compact"]["connected"]["connected_security"]["passphrase_check"] == "basic_checks_met"
    saved = "".join(p.read_text() for p in tmp_path.rglob("*.json"))
    for secret in ("short-01", "fixture-correction-123"):
        assert secret not in saved + caplog.text + str(stages)


@pytest.mark.parametrize("answer", [False, "cancel", None])
def test_dismissing_password_dialog_stops_without_publishing(offline, monkeypatch, tmp_path, answer):
    spec = ConnectedRequest("wrong-credential", allow_passive_fallback=True)
    connect = Mock(return_value=failed("authentication_unconfirmed"))
    prompt = Mock(return_value=answer)
    monkeypatch.setattr(workflow, "connect_usb", connect)
    with pytest.raises(InterruptedError):
        workflow.assess(USB, AP, threading.Event(), lambda _: None, root=tmp_path,
                        connected_request=spec, retry_password=prompt)
    prompt.assert_called_once()
    connect.assert_called_once()
    assert not spec.secret and not list(tmp_path.rglob("manifest.json"))
    assert all("wrong-credential" not in p.read_text() for p in tmp_path.rglob("*.json"))


@pytest.mark.parametrize("outcome", ["ap_unavailable", "adapter_changed", "profile_read_failed",
                                     "cleanup_unconfirmed", "ip_configuration_unconfirmed"])
def test_other_connection_errors_never_request_password(offline, monkeypatch, tmp_path, outcome):
    prompt = Mock()
    monkeypatch.setattr(workflow, "connect_usb", Mock(return_value=failed(outcome)))
    with pytest.raises(ValueError, match=outcome):
        workflow.assess(USB, AP, threading.Event(), lambda _: None, root=tmp_path,
                        connected_request=ConnectedRequest("fixture-input"), retry_password=prompt)
    prompt.assert_not_called()
