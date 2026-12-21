"""English model briefs keyed to existing local, source-indexed Knowledge IDs."""
BRIEFS = {
 "wifi.passphrase_policy": "User-supplied passphrase checked locally for project length and exact repetition only. No inference about reuse, strength, or the advertised link rating.",
 "wifi.open": "Traditional open requires clear privacy and intact evidence of no RSN/WPA. No Wi-Fi encryption. Exclude OWE. Prefer authenticated encryption for private access.",
 "wifi.owe": "OWE encrypts without authenticating the peer. Require its AKM. Do not infer traditional open or identity assurance. Verify identity requirements.",
 "wifi.wpa": "Use the decoded WPA version and cipher independently. Legacy compatibility may expose a weaker option. No client choice is established. Review migration.",
 "wifi.wep": "WEP data suites are obsolete. Require a decoded WEP selector. Privacy alone is inconclusive. Retire the obsolete option.",
 "wifi.wpa2_personal": "RSN with PSK supports personal access control. Confirm modern pairwise and group ciphers separately. PSK says nothing about password strength.",
 "wifi.wpa2_enterprise": "Enterprise AKM indicates an authentication option. Certificate validation and server policy require separate evidence.",
 "wifi.wpa3_personal": "Inspect SAE, both PMF bits, ciphers and PSK coexistence. The usual SAE-only base profile requires PMF. Never infer certification or low risk from the name.",
 "wifi.wpa3_enterprise": "Suite indicators alone cannot establish an effective Enterprise profile. Verify the negotiated mode and trust policy independently.",
 "wifi.transition": "SAE plus PSK in one variant allows compatibility. Base PMF is normally capable, not required. Verify exceptions. Never infer a downgrade.",
 "wifi.cipher": "CCMP/GCMP protect data. Check both pairwise and group offers. WEP and TKIP are obsolete. A group management cipher is not a data cipher.",
 "wifi.akm": "Decoded AKM identifies advertised authentication choices. PSK and SAE do not establish credential quality or successful authentication.",
 "wifi.pmf": "MFPC indicates advertised capability and MFPR indicates a requirement. Optional PMF on WPA2 counts as support. A confirmed lack of capability leaves robust management frames without PMF. Unknown bits do not establish absence.",
 "wifi.wps": "An advertisement cannot establish PIN enrolment, disabled WPS or exploitability. Confirm enrolment settings separately.",
 "wifi.negotiated_connection": "Only explicit negotiated fields on the verified session are evidence. Association alone does not establish link protection.",
 "evidence.passive_capture": "The AP advertises options. No client selection, incident, firmware state or credential assurance follows. Resolve conflicts first.",
 "assessment.risk_uncertainty": "Select the bounded use scenario and consider conditional likelihood and impact. Abstain when prerequisites are absent. Coverage is independent.",
}


def briefs(ledger, knowledge):
    available = {k["knowledge_id"]: k for k in knowledge}
    required = {i for r in ledger["criteria"] for i in r["knowledge_refs"]} | {"assessment.risk_uncertainty"}
    if not required <= available.keys():
        raise ValueError("Required knowledge missing: " + ", ".join(sorted(required - available.keys())))
    return {k: BRIEFS[k] for k in sorted(required)}
