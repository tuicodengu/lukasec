"""Local status fixtures only. No live Wi-Fi, credentials or router access."""
import json
import socket
import threading
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock

import pytest
from jsonschema import ValidationError

from ai_core.decision import task
from ai_core.egress import validate_capture_egress
from ai_core.input import validate_ai_input
from collector import connected_nm as nm
from gui.pages.assessment_summary import short_review, usb_pmf, verified_usb_link
from processing.connected import connected_evidence, validate_connected
from processing.scoped_assessment import mechanism_ledger
from tests.test_connected_assessment import Bus, TARGET, USB, SECRET, offline, request
from tests.test_connected_partial import verified
from tests.test_passphrase_policy import simulated_session
from tests.wifi_evidence.fixtures import BSSID

STATUS = (f"bssid={BSSID}\nfreq=2412\nssid=DO-NOT-STORE\nkey_mgmt=WPA2-PSK\n"
          "pairwise_cipher=CCMP\ngroup_cipher=TKIP\npmf=1\nmgmt_group_cipher=AES-128-CMAC\nwpa_state=COMPLETED\n")
STATION = f"Station {BSSID} (on {USB})\n\tauthorized:\tyes\n\tassociated:\tyes\n\tMFP:\t\tyes\n"


@pytest.mark.parametrize("text,expected", [
    (STATION, True), (STATION.replace("MFP:\t\tyes", "MFP: no"), False),
    (STATION.replace("MFP", "other"), None), (STATION.replace("yes", "no"), None),
    (STATION.replace(USB, "wrong"), None), (STATION.replace(BSSID, "02:00:00:00:00:02"), None),
    (STATION + "   MFP: no\n", None), (STATION + STATION, None), ("", None),
])
def test_station_flag_belongs_to_verified_ap(text, expected):
    assert nm.station_pmf(text, USB, BSSID) is expected


@pytest.mark.parametrize("change", [
    ("2412", "2417"), (BSSID, "02:00:00:00:00:02"), ("COMPLETED", "ASSOCIATING"),
    ("key_mgmt", "wpa_state"), ("bssid=", "unrelated="),
])
def test_rejects_unbound_or_ambiguous_status(change):
    assert nm.supplicant_status(STATUS.replace(*change), TARGET) is None


def test_status_reads_only_bounded_negotiated_values():
    expected = {"mode": "WPA2-PSK", "cipher": "CCMP-128", "pmf": True}
    assert nm.supplicant_status(STATUS, TARGET) == expected
    assert nm.supplicant_status(STATUS.replace("pmf=1", "pmf=2"), TARGET) == expected
    unconfirmed = STATUS.replace("pmf=1", "ieee80211w=2").replace("CCMP", "unexpected").replace("WPA2-PSK", "???")
    assert nm.supplicant_status(unconfirmed, TARGET) == dict.fromkeys(expected)
    assert nm.supplicant_status(STATUS.replace("AES-128-CMAC", "UNKNOWN"), TARGET)["pmf"] is None
    assert nm.supplicant_status(STATUS.replace("pmf=1", "pmf=0").replace("AES-128-CMAC", "NONE"), TARGET)["pmf"] is False


@pytest.mark.parametrize("station,status,expected,source", [
    (STATION, STATUS, True, "both"), ("", STATUS, True, "supplicant"),
    (STATION, "", True, "driver"), ("", "", None, "unavailable"),
    (STATION.replace("MFP:\t\tyes", "MFP: no"), "", False, "driver"),
    (STATION.replace("MFP:\t\tyes", "MFP: no"), STATUS, None, "conflict"),
])
def test_live_worker_keeps_provenance_and_does_not_guess(offline, station, status, expected, source):
    nm._local_output.side_effect = [status, station]
    bus = Bus()
    bus.auth_mode = Mock(return_value=None)
    result = nm.collect(bus, request(), lambda: False)
    assert result["link"]["pmf"] is expected
    assert result["link_diagnostics"]["pmf_source"] == source
    assert result["link"]["cipher"] == ("CCMP-128" if status else None)
    assert result["link"]["akm"] == ("PSK" if status else None)
    assert "DO-NOT-STORE" not in json.dumps(result)
    assert SECRET not in str(nm._local_output.call_args_list)
    commands = [entry.args[0] for entry in nm._local_output.call_args_list]
    assert commands == [["/usr/sbin/wpa_cli", "-p", "/run/wpa_supplicant", "-i", USB, "status"],
                        ["/usr/sbin/iw", "dev", USB, "station", "get", BSSID]]
    assert bus.cleaned == [("/our-profile", "/our-active")]


def test_local_authorization_only_for_blocked_status_with_explicit_opt_in(offline, monkeypatch):
    monkeypatch.setattr(nm.os, "access", lambda *args: False)
    monkeypatch.setattr(nm.Path, "is_dir", lambda self: True)
    monkeypatch.setattr(nm.Path, "is_file", lambda self: True)
    nm._local_output.side_effect = ["", STATUS, STATION]
    data = nm.collect(Bus(), dict(request(), allow_local_authorization=True), lambda: False)
    assert data["link"]["pmf"] is True
    assert data["link_diagnostics"]["status_access"] == "read"
    assert nm._local_output.call_args_list[1].args[0] == [
        "/usr/bin/pkexec", "--disable-internal-agent", "/usr/sbin/wpa_cli",
        "-p", "/run/wpa_supplicant", "-i", USB, "status"]
    nm._local_output.reset_mock()
    nm._local_output.side_effect = ["", "", STATION]
    result = nm.collect(Bus(), dict(request(), allow_local_authorization=True), lambda: False)
    assert result["link_diagnostics"] == {"status_access": "restricted", "pmf_source": "driver"}
    assert result["outcome"] == "verified" and result["link"]["cipher"] is None


def test_worker_skips_reads_for_incomplete_connection_and_handles_cancellation(offline):
    bus = Bus()
    bus.dhcp = False
    result = nm.collect(bus, request(), lambda: False)
    assert result["link"]["pmf"] is None and not result["link_diagnostics"]
    nm._local_output.side_effect = InterruptedError
    bus = Bus()
    with pytest.raises(InterruptedError):
        nm.collect(bus, request(), lambda: False)
    assert bus.cleaned and not bus.active


def test_mixed_sources_never_combine_different_auth_modes(offline):
    nm._local_output.side_effect = [STATUS.replace("WPA2-PSK", "SAE"), STATION]
    result = nm.collect(Bus(), request(), lambda: False)
    assert all(result["link"][key] is None for key in ("pmf", "cipher", "akm", "protocol"))
    assert result["link_diagnostics"]["pmf_source"] == "conflict"


def test_open_session_does_not_request_local_authorization(offline):
    bus = Bus()
    bus.open = True
    data = nm.collect(bus, dict(request(secret=""), allow_local_authorization=True), lambda: False)
    nm._local_output.assert_not_called()
    evidence = {"connected": connected_evidence(data)["projection"]}
    assert usb_pmf(verified_usb_link(evidence)) == "Không áp dụng"


def test_optional_observer_errors_do_not_break_the_connection(monkeypatch):
    with pytest.raises(InterruptedError):
        nm._local_output(["unused"], lambda: True)
    monkeypatch.setattr(nm.subprocess, "Popen", Mock(side_effect=PermissionError))
    assert nm._local_output(["unavailable"], lambda: False) == ""


@pytest.mark.parametrize("pmf", [True, False, None])
def test_connected_contract_replay_and_local_privacy(tmp_path, monkeypatch, pmf):
    raw = verified()
    raw["link"].update(pmf=pmf, cipher="GCMP-256")
    raw["link_diagnostics"] = {"pmf_source": "driver" if pmf is not None else "unavailable",
                               "status_access": "read", "other": "DO-NOT-STORE"}
    folder = simulated_session(monkeypatch, tmp_path, "example-3456", connection=raw)
    payload = json.loads((folder / "ai_input.json").read_text())
    validate_ai_input(payload, require_context=True)
    evidence = payload["evidence"]
    validate_capture_egress(evidence)
    assert "link_diagnostics" not in json.dumps(payload)
    assert all("DO-NOT-STORE" not in path.read_text() for path in folder.glob("*.json"))
    assert "connected-link" not in json.dumps(task(**payload)[0]["evidence"])
    assert evidence["observations"]["negotiated_security"]["value"] is None
    ledger = mechanism_ledger(evidence)
    assert ledger["configuration"] == "GOOD" and ledger["coverage"] == "SUFFICIENT"
    saved_link = verified_usb_link(evidence)
    assert saved_link["akm"] == "PSK" and saved_link["cipher"] == "GCMP-256"
    assert usb_pmf(saved_link) == {True: "Đang dùng", False: "Không dùng", None: "Chưa xác minh"}[pmf]
    bad = deepcopy(evidence)
    for field, invalid in (("pmf", "unknown"), ("pmf", 0), ("cipher", SECRET)):
        bad["connected"]["connected_security"][field] = invalid
        with pytest.raises(ValidationError):
            validate_capture_egress(bad)
        bad = deepcopy(evidence)


def test_session_coverage_and_advertisement_are_independent():
    raw = verified()
    raw["link"].update(pmf=False, cipher="CCMP-128")
    projection = connected_evidence(raw)["projection"]
    evidence = {"connected": projection}
    ledger = mechanism_ledger(evidence)
    assert ledger["coverage"] == "INSUFFICIENT" and not ledger["eligible"]
    assert "PMF" not in str(short_review(None, ledger, evidence, ""))
    assert usb_pmf(verified_usb_link(evidence)) == "Không dùng"
    projection["connected_security"]["stability"] = "unknown"
    assert not verified_usb_link(evidence)
    with pytest.raises(ValueError):
        validate_connected(projection)


@pytest.mark.skipif(not Path("/usr/sbin/wpa_cli").is_file() or not hasattr(socket, "AF_UNIX"), reason="Ubuntu wpa_cli needed")
def test_installed_wpa_cli_with_synthetic_control_socket(tmp_path):
    # Exercise the real CLI and its output format without touching system control sockets.
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(str(tmp_path / "wlxmock"))
        server.settimeout(3)
        requests = []
        def reply():
            data, target = server.recvfrom(100)
            requests.append(data)
            server.sendto(STATUS.encode(), target)
        thread = threading.Thread(target=reply, daemon=True)
        thread.start()
        output = nm._local_output(["/usr/sbin/wpa_cli", "-p", str(tmp_path), "-i", "wlxmock", "status"], lambda: False)
        thread.join(3)
    assert requests == [b"STATUS"]
    assert nm.supplicant_status(output, TARGET)["cipher"] == "CCMP-128"
