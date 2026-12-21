"""Build the bounded model task and verify its choices against the unmodified evidence."""
import re
from jsonschema import Draft202012Validator
from knowledge_base.briefs import briefs
from processing.scoped_assessment import CASES, ABSTAIN, mechanism_ledger, GOOD, POOR, IMPROVE
from processing.methodology import POLICY, RUBRICS
from processing.passphrase_policy import ACTIONS, CRITERION, TOPIC, verified_check


def task(evidence, knowledge, *, methodology_version=POLICY):
    ledger = mechanism_ledger(evidence, methodology_version=methodology_version)
    rubric = RUBRICS[methodology_version]
    # Keep the advertised profile separate from the optional, bounded policy result.
    ap = [r for r in ledger["criteria"] if r["criterion"] not in ("Connected security", CRITERION)
          and r["status"] != "INFORMATIONAL"]
    unique = {}
    for item in ap:
        key = (item["criterion"], item["status"], item["observation"], tuple(item["knowledge_refs"]))
        if key not in unique:
            unique[key] = dict(item, evidence_refs=[])
        unique[key]["evidence_refs"].extend(item["evidence_refs"])
    ap = list(unique.values())
    cases = ledger["eligible"] + ["unresolved"]
    options = {key:dict(zip(("condition","likelihood","impact","risk"), CASES[key])) for key in cases}
    prompt = dict(scope=ledger["scope"], evidence=ap, coverage=ledger["coverage"],
                  knowledge=briefs(dict(criteria=ap), knowledge), risk_policy=rubric["risk_levels"],
                  scenarios=options, actions=ledger["recommendations"],
                  output="scenario (key), synthesis (one sentence), priority (exact action), emphasis (one supported perspective)")
    emphases = ["scope limits", "configuration evidence"]
    if any(r["status"] in (IMPROVE, POOR) for r in ap):
        emphases.append("conditional exposure")
    if any(r["status"] == GOOD for r in ap):
        emphases.append("protective controls")
    prompt["perspectives"] = emphases
    prompt["scope_decision"] = {"observed_preconditions":ledger["eligible"],
                                "missing_required_link_evidence":not bool(ledger["eligible"])}
    fields = dict(emphasis={"enum":emphases}, scenario={"enum":cases},
                  synthesis={"type":"string","minLength":12,"maxLength":360}, priority={"enum":ledger["recommendations"]})
    if check := verified_check(evidence.get("connected") or {}):
        entry = next(r for r in ledger["criteria"] if r["criterion"] == CRITERION)
        prompt["credential_review"] = dict(check=check, evidence=entry, actions=list(ACTIONS[check]))
        prompt["knowledge"][TOPIC] = briefs(dict(criteria=[entry]), knowledge)[TOPIC]
        prompt["output"] += ". Separately choose credential_action from credential_review.actions. Do not change the link scenario or mention this check in synthesis."
        fields["credential_action"] = {"enum": list(ACTIONS[check])}
    spec = {"type":"object", "additionalProperties":False, "properties":fields,"required":list(fields)}
    return prompt, spec


def grounded_alternatives(ledger, key):
    """A second, extractive pass can select only statements with traceable facts."""
    if key == "unresolved":
        return ["The record does not support a reliable link scenario.",
                "Review the evidence limitations before assigning a risk level."]
    if key == "protected_link":
        return ["The advertised authentication and modern data ciphers support a protected link under the stated assumptions.",
                "The sampled profile offers authenticated encryption. Actual client selection remains unknown."]
    if key == "open_link":
        return ["Traditional open Wi-Fi offers no link encryption or Wi-Fi access authentication.",
                "An ordinary open link leaves confidentiality dependent on protection at other layers."]
    if key == "pmf_gap":
        return ["The base profile and observed PMF bits differ. Verify the effective profile.",
                "A management protection mismatch may affect compatible clients if the base profile applies."]
    if key == "wpa2_no_pmf":
        return ["The WPA2 profile advertises no PMF capability for robust management frames.",
                "Modern data encryption does not provide PMF for this advertised WPA2 profile."]
    if key == "legacy_group":
        return ["An obsolete group cipher limits group traffic protection even with a modern pairwise option.",
                "The group suite is obsolete. Individual client cipher selection remains unknown."]
    if key == "legacy_option":
        return ["The advertised legacy option could reduce link protection if selected by a compatible client.",
                "The sample includes modern and legacy compatibility options. Actual client selection is unknown."]
    return ["The sample offers obsolete data protection. Exposure depends on client selection.",
            "The advertised legacy data cipher may reduce link protection if used."]


def supported_text(text, ledger):
    from processing.validate_ai_output import asserts_unobserved
    facts = " ".join(r["observation"] for r in ledger["criteria"] if r["status"] != "INFORMATIONAL").casefold()
    if asserts_unobserved(text) or not text.strip() or re.search(
        r"(?i)\b(?:high|medium|low)\s+risk|\brisk (?:is |of )?(?:high|medium|low)|"
        r"\b(?:firmware|password|passphrase|credentials?|pin|attacks?|breach|exploitable|vulnerability|hacked|"
        r"weak authentication|weak encryption|no encryption|strong authentication|unprotected network|guarantees?|certified|completely secure|fully secure|no risk|clients? (?:use|negotiated)|"
        r"dhcp|gateway|firewall|dns|signal strength|wps (?:enabled|disabled)|internet)\b|https?://|[\r\n]", text):
        return False
    for term in ("wpa1","wpa2","wpa3","tkip","wep","ccmp","gcmp","sae","psk","owe","802.1x","wps","open"):
        if re.search(r"\b"+re.escape(term)+r"\b",text.casefold()) and term not in facts:
            return False
    if re.search(r"(?i)\b(?:PMF|management frame protection)\b",text):
        if "capable=unknown" in facts or "capable=" not in facts:
            return False
        if re.search(r"(?i)(?:PMF|management frame protection) (?:is )?(?:mandatory|required|enabled)",text) and "required=true" not in facts:
            return False
        if re.search(r"(?i)(?:lacks? PMF|no PMF|PMF (?:is )?(?:disabled|absent|unsupported))",text) and "capable=false" not in facts:
            return False
    return True


def assemble(evidence, knowledge, decision, model, *, methodology_version=POLICY):
    _, spec = task(evidence, knowledge, methodology_version=methodology_version)
    Draft202012Validator(spec).validate(decision)
    ledger = mechanism_ledger(evidence, methodology_version=methodology_version)
    key = decision["scenario"]
    condition, likelihood, impact, risk = CASES[key]
    rows = ledger["criteria"]
    positives = [r for r in rows if r["status"] == GOOD and r["criterion"] != CRITERION]
    concern = {"legacy_group":{"Encryption","Legacy compatibility"},
               "legacy_option":{"Legacy compatibility","Encryption","Protocol"},
               "obsolete_data":{"Encryption"}, "open_link":{"Encryption","Protocol","Authentication"},
               "pmf_gap":{"PMF"}, "wpa2_no_pmf":{"PMF"}}.get(key,set())
    findings = [r for r in rows if r["criterion"] in concern and r["status"] in (POOR,IMPROVE)]
    basis = (positives if risk == "LOW" else findings) or [r for r in rows if r["evidence_refs"]]
    refs = sorted({ref for row in basis for ref in row["evidence_refs"]})
    topics = sorted({"assessment.risk_uncertainty"} | {k for row in basis for k in row["knowledge_refs"]})
    if risk != ABSTAIN and (not refs or (risk != "LOW" and not findings)):
        raise ValueError("Missing evidence for scenario")
    if risk != ABSTAIN and re.search(r"(?i)insufficient evidence|cannot (?:assess|determine)|lacks? reliable evidence",decision["synthesis"]):
        raise ValueError("Unsupported model synthesis")
    if re.search(r"(?i)\b(?:open_link|legacy_group|legacy_option|protected_link|obsolete_data|pmf_gap|wpa2_no_pmf)\b|"
                 r"applies without|lacks the required authentication|legacy (?:cipher )?CCMP|"
                 r"(?:WPA2|PSK) (?:is |are )?(?:weak|insecure)|(?:PMF|WPS) is (?:off|on)\b",
                 decision["synthesis"]):
        raise ValueError("Unsupported model synthesis")
    if key == "legacy_group" and "group" not in decision["synthesis"].casefold():
        raise ValueError("Unsupported model synthesis")
    if not supported_text(decision["synthesis"], ledger):
        raise ValueError("Unsupported model synthesis")
    if key == "protected_link" and re.search("(?i)obsolete|unprotected|legacy (?:option|cipher)|unauthenticated|without encryption", decision["synthesis"]):
        raise ValueError("Unsupported model synthesis")
    ledger.pop("eligible")
    priority = decision["priority"]
    ledger["recommendations"] = [priority] + [t for t in ledger["recommendations"] if t != priority]
    if "credential_action" in decision:
        ledger["recommendations"].insert(0, decision["credential_action"])
    return dict(schema_version="2.0.0",assessment_id=evidence["assessment_id"],analysis_status="completed",
                model=model, **ledger, synthesis_mode="extractive" if decision["synthesis"] in grounded_alternatives(ledger,key) else "generative", overall_risk=risk, summary=decision["synthesis"], decision=decision,
                scenario=dict(condition=condition,likelihood=likelihood,impact=impact,
                              evidence_refs=refs,knowledge_refs=topics),
                findings=findings, positive_findings=positives)


def validate_report(result, evidence, knowledge):
    from ai_core.input import reject_identifiers
    version = result["methodology_version"]
    source_version = ((evidence.get("assessment_context") or {}).get("methodology") or {}).get("version")
    if source_version in RUBRICS and tuple(map(int, version.split("."))) < tuple(map(int, source_version.split("."))):
        raise ValueError("Archived policy does not apply to this assessment")
    expected = assemble(evidence, knowledge, result["decision"], result["model"], methodology_version=version)
    if result != expected:
        raise ValueError("Assessment differs from the supported scenario, evidence, coverage or references")
    reject_identifiers(result)
