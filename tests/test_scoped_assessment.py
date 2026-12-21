"""Independent acceptance table for synthetic settings. These are never published as captures."""
from copy import deepcopy
from types import SimpleNamespace
import json
import pytest
from jsonschema import ValidationError
from ai_core.decision import assemble, grounded_alternatives, task
from ai_core.input import validate_ai_input
from ai_core.providers.local_qwen import LocalQwenAnalyzer
from application.wifi_evidence.service import WifiEvidenceService
from application.wifi_evidence.library import risk_reference
from processing.scoped_assessment import mechanism_ledger, ABSTAIN
from processing.validate_ai_output import validate_ai_output
from tests.wifi_evidence.fixtures import BSSID, synthetic_row, synthetic_assessment
from tests.test_connected_partial import verified, AP

# Expected from explicitly set flags and the published project policy, never from model outputs.
EXPECT = {
    "open": ("POOR","open_link","HIGH"), "wep": ("POOR","obsolete_data","HIGH"),
    "wpa_tkip": ("POOR","obsolete_data","HIGH"), "mixed": ("POOR","legacy_option","MEDIUM"),
    "wpa2_ccmp": ("GOOD","protected_link","LOW"), "pmf_off": ("NEEDS_IMPROVEMENT","wpa2_no_pmf","MEDIUM"),
    "wps": ("GOOD","protected_link","LOW"), "transition": ("GOOD","protected_link","LOW"),
    "sae": ("EXCELLENT","protected_link","LOW"), "owe": ("NEEDS_IMPROVEMENT","unresolved",ABSTAIN),
    "missing": ("UNKNOWN","unresolved",ABSTAIN), "conflict": ("UNKNOWN","unresolved",ABSTAIN),
    "pmf_mismatch": ("NEEDS_IMPROVEMENT","pmf_gap","MEDIUM"),
}


def fixture(case, *, wps=False):
    row = synthetic_row(pmfc="True",pmfr="True",wps=wps or case=="wps")
    row["wlan.fixed.beacon"] = ["100"]
    if case in ("open","wpa_tkip","missing"):
        row = {k:v for k,v in row.items() if not k.startswith("wlan.rsn.")}
        if case == "open":
            row["wlan.fixed.capabilities.privacy"] = ["False"]
        if case == "missing":
            del row["wlan.fixed.capabilities.privacy"]
    if case in ("wpa_tkip","mixed"):
        row["wlan.wfa.ie.wpa.version"] = ["1"]
        for key in ("ucs","mcs","akms"):
            row[f"wlan.wfa.ie.wpa.{key}.oui"] = ["00:50:f2"]
            row[f"wlan.wfa.ie.wpa.{key}.type"] = ["2" if case == "wpa_tkip" or key == "akms" else "4"]
    if case == "wep":
        for mode in ("pcs","gcs"):
            row[f"wlan.rsn.{mode}.type"] = ["1"]
    if case in ("sae","pmf_mismatch","transition","owe"):
        modes = {"transition":["2","8"], "owe":["18"]}.get(case,["8"])
        row["wlan.rsn.akms.type"] = modes
        row["wlan.rsn.akms.oui"] = ["4012"] * len(modes)
    if case in ("transition","pmf_off","pmf_mismatch"):
        row["wlan.rsn.capabilities.mfpr"] = ["False"]
    if case == "pmf_off":
        row["wlan.rsn.capabilities.mfpc"] = ["False"]
    rows = [row]
    if case == "conflict":
        second = deepcopy(row)
        second["frame.number"] = ["2"]
        second["wlan.rsn.capabilities.mfpr"] = ["False"]
        rows.append(second)
    data = WifiEvidenceService().build_evidence(synthetic_assessment(rows),BSSID)
    assert data["compact"]["provenance"] == "synthetic"
    return dict(evidence=data["compact"],knowledge=data["knowledge"])


def decision(payload, key):
    request,_ = task(**payload)
    return dict(scenario=key,emphasis="scope limits",priority=request["actions"][0],
                synthesis="Review only the sampled profile within its stated scope.")


@pytest.mark.parametrize("with_wpa2", [False, True])
def test_wpa1_is_poor_even_with_ccmp_and_no_tkip(with_wpa2):
    row = synthetic_row(pmfc="True", pmfr="True")
    row["wlan.fixed.beacon"] = ["100"]
    if not with_wpa2:
        row = {k: v for k, v in row.items() if not k.startswith("wlan.rsn.")}
    row["wlan.wfa.ie.wpa.version"] = ["1"]
    for key, selector in (("ucs", "4"), ("mcs", "4"), ("akms", "2")):
        row[f"wlan.wfa.ie.wpa.{key}.oui"] = ["00:50:f2"]
        row[f"wlan.wfa.ie.wpa.{key}.type"] = [selector]
    evidence = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)["compact"]
    ledger = mechanism_ledger(evidence)
    checks = {r["criterion"]: r for r in ledger["criteria"]}
    assert "CCMP" in checks["Encryption"]["observation"] and "TKIP" not in str(checks)
    assert ("WPA2" in checks["Protocol"]["observation"]) == with_wpa2
    assert ledger["configuration"] == checks["Protocol"]["status"] == "POOR"


@pytest.mark.parametrize("partial", [False, True])
def test_wpa1_tkip_with_wpa2_ccmp_remains_medium_in_both_rating_paths(partial):
    row = synthetic_row()
    if not partial:
        row["wlan.fixed.beacon"] = ["100"]
    row["wlan.wfa.ie.wpa.version"] = ["1"]
    for key in ("ucs", "mcs", "akms"):
        row[f"wlan.wfa.ie.wpa.{key}.oui"] = ["00:50:f2"]
        row[f"wlan.wfa.ie.wpa.{key}.type"] = ["2"]
    data = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)
    evidence = data["compact"]
    payload = dict(evidence=evidence, knowledge=data["knowledge"])
    ledger = mechanism_ledger(evidence)
    assert ledger["configuration"] == "POOR"
    enc = next(c["observation"] for c in ledger["criteria"] if c["criterion"] == "Encryption")
    assert "CCMP" in enc and "TKIP" in enc
    scenario = "unresolved" if partial else "legacy_option"
    output = assemble(**payload, decision=decision(payload, scenario), model="fixture")
    validate_ai_output(output, **payload)
    ref = risk_reference(output, ledger, evidence, data["full"]["extensions"]["evidence_quality"])
    assert (ref.level if ref else output["overall_risk"]) == "MEDIUM"
    assert bool(ref) == partial


def test_pmf_fallback_sentences_describe_management_protection_only():
    payload = fixture("pmf_off")
    ledger = mechanism_ledger(payload["evidence"])
    for text in grounded_alternatives(ledger, "wpa2_no_pmf"):
        choice = dict(decision(payload, "wpa2_no_pmf"), synthesis=text)
        output = assemble(**payload, decision=choice, model="fixture")
        validate_ai_output(output, **payload)
        assert output["synthesis_mode"] == "extractive" and output["overall_risk"] == "MEDIUM"
        assert "PMF" in text and "WPA2" in text


@pytest.mark.parametrize("case", list(EXPECT))
def test_scoped_contract(case):
    payload = fixture(case)
    validate_ai_input(payload,require_context=True)
    config,key,risk = EXPECT[case]
    ledger = mechanism_ledger(payload["evidence"])
    assert ledger["configuration"] == config
    doc = assemble(**payload,decision=decision(payload,key),model="synthetic-test")
    validate_ai_output(doc,**payload)
    assert doc["overall_risk"] == risk
    if risk == "LOW":
        assert not doc["findings"] and doc["positive_findings"] and doc["scenario"]["evidence_refs"]
    if case == "wps":
        assert next(r for r in doc["criteria"] if r["criterion"]=="WPS")["status"] == "INFORMATIONAL"
    if case == "mixed":
        assert "TKIP" not in json.dumps(doc)
    if case == "owe":
        assert "Traditional Open" not in json.dumps(doc) and doc["coverage"] == "SUFFICIENT"
    if case in ("missing","conflict"):
        assert doc["coverage"] != "SUFFICIENT"
    for field in ("coverage","configuration","overall_risk"):
        tampered = deepcopy(doc)
        tampered[field] = {"coverage":"PARTIAL","configuration":"POOR","overall_risk":"HIGH"}[field]
        if tampered != doc:
            with pytest.raises((ValidationError,ValueError)):
                validate_ai_output(tampered,**payload)
    for field in ("knowledge_refs","evidence_refs"):
        forged = deepcopy(doc)
        forged["scenario"][field] = ["fabricated"]
        with pytest.raises(ValueError):
            validate_ai_output(forged,**payload)


def test_connected_only_does_not_establish_advertised_suites():
    from processing.connected import connected_evidence
    observed = connected_evidence(verified())["projection"]
    ledger = mechanism_ledger(dict(connected=observed))
    assert not ledger["eligible"] and ledger["coverage"] == "INSUFFICIENT"
    assert ledger["scope"] == "connected_only"
    assert "No advertised security profile" in ledger["limitations"][0]
    assert all(r["status"] == "UNKNOWN" for r in ledger["criteria"])
    assert "PSK" in ledger["criteria"][0]["observation"]


def test_provider_failure_never_constructs_a_rating(tmp_path,monkeypatch):
    provider = LocalQwenAnalyzer(tmp_path,tmp_path)
    monkeypatch.setattr(provider,"_load",lambda:None)
    monkeypatch.setattr(provider,"_generate",lambda *args: (_ for _ in ()).throw(RuntimeError("test outage")))
    with pytest.raises(RuntimeError,match="test outage"):
        provider.analyze(**fixture("open"))
    assert not provider.last_contract_valid


def test_invalid_scenario_and_invented_claims_are_blocked():
    payload = fixture("pmf_off")
    for text in ("The password is weak.", "WPS PIN is enabled.", "The device supports SAE.",
                 "PMF is required.", "A firmware vulnerability was observed.", "There is no risk."):
        bad = decision(payload,"wpa2_no_pmf")
        bad["synthesis"] = text
        with pytest.raises(ValueError):
            assemble(**payload,decision=bad,model="fixture")
    with pytest.raises(ValidationError):
        assemble(**payload,decision=decision(payload,"open_link"),model="fixture")
    with pytest.raises(ValidationError):
        assemble(**payload,decision=decision(payload,"protected_link"),model="fixture")
    assert assemble(**payload,decision=decision(payload,"unresolved"),model="fixture")["overall_risk"] == ABSTAIN


def test_group_protection_is_distinct_from_pairwise_negotiation():
    row = synthetic_row(pmfc="True", pmfr="True")
    row["wlan.fixed.beacon"] = ["100"]
    row["wlan.rsn.gcs.type"] = ["2"]
    data = WifiEvidenceService().build_evidence(synthetic_assessment([row]), BSSID)
    payload = dict(evidence=data["compact"], knowledge=data["knowledge"])
    assert mechanism_ledger(payload["evidence"])["eligible"] == ["legacy_group"]
    choice = decision(payload, "legacy_group")
    choice["synthesis"] = "The advertised TKIP group cipher limits group protection alongside CCMP."
    report = assemble(**payload, decision=choice, model="synthetic-test")
    validate_ai_output(report, **payload)
    assert report["overall_risk"] == "MEDIUM"
    assert "unicast" in report["scenario"]["likelihood"]
