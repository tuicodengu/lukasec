"""Deterministic fact ledger and admissible scenarios. Only a validated AI decision assigns risk."""
from processing.advertisement_review import MODERN, pmf_policy
from processing.technical_rules import DATA_CIPHERS, LEGACY, advisory_pmf, grade_wpa2_capability, known, profiles, selectors
from processing.methodology import CAPABILITY_POLICY, POLICY, PREVIOUS_POLICY, RUBRICS, WPS_POLICY
from processing.passphrase_policy import CRITERION, OBSERVATIONS, TOPIC, verified_check

GOOD, IMPROVE, POOR, UNKNOWN, NA = "GOOD", "NEEDS_IMPROVEMENT", "POOR", "UNKNOWN", "NOT_APPLICABLE"
EXCELLENT, FAIR = "EXCELLENT", "FAIR"
ABSTAIN = "INSUFFICIENT_EVIDENCE"
NAMES = {"wifi.wpa": "WPA1", "wifi.wep": "WEP", "wifi.wpa2_personal": "WPA2-Personal",
         "wifi.wpa2_enterprise": "WPA2-Enterprise", "wifi.wpa3_personal": "WPA3-Personal candidate",
         "wifi.wpa3_enterprise": "WPA3-Enterprise candidate", "wifi.transition": "WPA2/WPA3 Transition",
         "wifi.owe": "OWE", "wifi.open": "Traditional Open"}
# No scores. Conditions, implications and an admissible qualitative range are project policy.
CASES = {
    "protected_link": ("A client uses the advertised authenticated profile with a sound credential and implementation.",
                       "Exposure through the observed data cipher is unlikely under those assumptions.",
                       "Residual exposure is limited to the assessed link protection, excluding credentials and endpoints.", "LOW"),
    "open_link": ("Sensitive traffic relies on this ordinary open link without independent protection.",
                  "Loss of link confidentiality is expected whenever this configuration is used.",
                  "The Wi-Fi layer provides no confidentiality for that traffic. Application encryption can limit harm.", "HIGH"),
    "obsolete_data": ("A client uses the advertised obsolete data protection for sensitive traffic.",
                      "Exposure is plausible when that option is used. Actual client selection is unknown.",
                      "Loss of link protection can substantially affect confidentiality or integrity.", "HIGH"),
    "legacy_group": ("Group-addressed traffic uses the advertised obsolete group cipher alongside a modern pairwise option.",
                     "The group protection gap applies whenever this group suite is used, even with modern unicast.",
                     "Group traffic can have reduced protection. The negotiated unicast cipher is unknown.", "MEDIUM"),
    "legacy_option": ("A compatible client selects a legacy option while modern options are also offered.",
                      "Use is plausible for older clients but is not observed.",
                      "Reduced protection is conditional on the chosen option and applies to that link.", "MEDIUM"),
    "pmf_gap": ("The advertised base profile applies without an overriding profile or exception.",
                "A protection mismatch is plausible for clients relying on this profile.",
                "The impact is limited to applicable robust management frames and compatibility.", "MEDIUM"),
    "wpa2_no_pmf": ("A client connects using the advertised WPA2 profile without PMF capability.",
                    "Robust management frames would lack PMF protection on this link. The sample cannot establish whether disruption occurred.",
                    "Connection availability may be affected even though data frames use modern encryption.", "MEDIUM"),
    "unresolved": ("A reliable exposure scenario cannot be selected for this scope.",
                   "Likelihood cannot be established from the available observations.",
                   "Impact remains undetermined. Missing information is not a weakness.", ABSTAIN),
}
LIMITS = ["This is a sample of advertised link settings, not a whole-network safety certificate.",
          "An offered suite does not establish client selection, an incident or the absence of incidents.",
          "Connection outcome and IP settings do not establish security, isolation or Internet access."]
UNKNOWNS = ["Credential strength and reuse", "Router administration and firmware security",
            "WPS PIN enrolment", "Firewall and client isolation", "Attack occurrence"]


def mechanism_ledger(evidence, *, methodology_version=POLICY):
    if methodology_version not in RUBRICS:
        raise ValueError("Unsupported link assessment policy")
    rows, cases, tips = [], set(), []
    graded_personal = methodology_version in (CAPABILITY_POLICY, POLICY)
    informational_wps = methodology_version == WPS_POLICY or graded_personal
    profile_grades = set()
    policy_check = verified_check(evidence.get("connected") or {})
    ctx = evidence.get("assessment_context") or {}
    variants = evidence.get("advertised_security") or []
    conflicts = evidence.get("conflicting_evidence") or []
    disputed = {c.get("field", "").removeprefix("features.") for c in conflicts}
    def row(name, state, text, refs, topics):
        rows.append(dict(criterion=name, status=state, observation=text, evidence_refs=refs,
                         knowledge_refs=sorted(set(topics))))
    def tip(text):
        if text not in tips:
            tips.append(text)
    incomplete = not variants or ctx.get("evidence_quality") != "EVIDENCE_READY"
    source_missing = incomplete
    unsupported = False
    for variant in variants:
        f = variant["features"]
        ref = [variant["evidence_id"]]
        modes = set(profiles(f))
        current = modes - {"wifi.wpa", "wifi.wep"}
        privacy = known(f, "privacy")
        wpa = "wifi.wpa" in modes
        pair = selectors(f, ("pairwise_ciphers",))
        group = selectors(f, ("group_cipher",))
        data = selectors(f, DATA_CIPHERS)
        old = data & LEGACY
        auth = selectors(f, ("akm_suites",))
        single = len(current) == 1 and current <= NAMES.keys()
        open_ok = ("wifi.open" in modes and not data and not auth and not conflicts and not source_missing
                   and all(f.get(k, {}).get("status") == "unknown" and f[k].get("reason") == "not_observed"
                           for k in ("rsn_version", "wpa_version", "security_protocol",
                                     "akm_suites", "pairwise_ciphers", "group_cipher")))
        known_mode = single and "wifi.open" not in current and privacy is True and known(f, "rsn_version") == 1
        modern = bool(pair and group and data <= MODERN)
        transition = "wifi.transition" in modes
        owe = current == {"wifi.owe"}
        policy = pmf_policy(f)
        advisory = methodology_version != PREVIOUS_POLICY and known_mode and advisory_pmf(f)
        # Grade only complete profiles after all checks. An obsolete option or
        # a PMF mismatch still takes precedence over any individual profile.
        personal = graded_personal and known_mode and not wpa and not old
        grade_wpa2 = (graded_personal and known_mode and grade_wpa2_capability(f)
                      and (methodology_version == POLICY or current == {"wifi.wpa2_personal"}))
        if grade_wpa2 and methodology_version == CAPABILITY_POLICY:
            profile_grades.add(FAIR)
        elif personal and current == {"wifi.wpa3_personal"}:
            profile_grades.add(EXCELLENT)
        else:
            profile_grades.add(GOOD)
        mode_names = ", ".join(NAMES[x] for x in sorted(modes) if x in NAMES)
        if not single and not (wpa or old):
            incomplete = True
        if "wifi.open" in modes and not open_ok:
            mode_names = ""
        def add(name, status, text, topics, fields):
            if disputed.intersection(fields):
                status, text = UNKNOWN, "Conflicting observations. Compare the cited variants."
            row(name, status, text, ref, topics or ["evidence.passive_capture"])
        protocol = POOR if open_ok or wpa or "wifi.wep" in modes else (
            IMPROVE if transition and not graded_personal else GOOD if known_mode else UNKNOWN)
        add("Protocol", protocol, mode_names or "No reliable profile identification.",
            list(modes) if mode_names else [], ("privacy", "rsn_version", "wpa_version", "security_protocol", "akm_suites"))
        enc_state = POOR if open_ok or old else GOOD if modern and known_mode else UNKNOWN
        def names(items):
            return ", ".join(sorted(items)) or "unknown"
        enc = "No link encryption." if open_ok else f"Pairwise: {names(pair)}. Group: {names(group)}."
        if legacy_data := selectors(f, ("wpa_pairwise_ciphers", "wpa_group_cipher")):
            enc += f" WPA data suites: {names(legacy_data)}."
        add("Encryption", enc_state, enc, ["wifi.open"] if open_ok else ["wifi.cipher"] if data else [], DATA_CIPHERS)
        auth_state = POOR if open_ok else UNKNOWN if not known_mode or not auth or "unknown" in auth else (
            IMPROVE if owe else GOOD)
        detail = "No Wi-Fi access authentication." if open_ok else names(auth)
        if owe:
            detail += ". Encrypted without peer authentication."
        add("Authentication", auth_state, detail, ["wifi.open"] if open_ok else
            ["wifi.akm"] + (["wifi.owe"] if owe else []) if auth else [], ("akm_suites", "rsn_version"))
        bits = [known(f, name) for name in ("pmf_capable", "pmf_required")]
        pmf_state = NA if open_ok or (wpa and not current) else UNKNOWN
        if owe and bits[0] is True and bits[1] is True:
            pmf_state = GOOD
        if grade_wpa2 and advisory:
            # MFPC describes the AP's capability even if a USB session does not
            # use PMF. A missing bit is not an observed zero.
            if bits[0] is True:
                pmf_state = GOOD
            elif bits[0] is False:
                pmf_state = IMPROVE
            else:
                incomplete = True
        elif advisory:
            pmf_state = "INFORMATIONAL"
        elif known_mode and policy in {"observed", "required_missing", "hardening"}:
            pmf_state = GOOD if policy == "observed" else IMPROVE
        bit_text = ", ".join(k + "=" + (str(v).lower() if type(v) is bool else "unknown")
                             for k, v in zip(("capable", "required"), bits))
        add("PMF", pmf_state, bit_text if pmf_state != NA else "Outside this profile.",
            ["wifi.pmf"] if any(type(b) is bool for b in bits) else [],
            ("pmf_capable", "pmf_required", "akm_suites", "rsn_version"))
        wps = known(f, "wps_advertisement") is True
        if informational_wps:
            # Passive setup attributes describe what the AP announced. They cannot
            # prove PIN acceptance, an unauthorized enrollment or a security incident.
            observed = f.get("wps_advertisement") or {}
            if wps:
                text = "WPS advertised. PIN enrolment unverified."
            elif observed.get("reason") == "not_observed":
                text = "WPS not observed in the sample."
            else:
                text = "WPS information unavailable."
            add("WPS", "INFORMATIONAL", text, ["wifi.wps"] if wps else [], ("wps_advertisement",))
        else:
            add("WPS", UNKNOWN, "WPS advertised. PIN enrolment unverified." if wps else
                "No verified enrolment state. Absence does not mean disabled.",
                ["wifi.wps"] if wps else [], ("wps_advertisement",))
        add("Legacy compatibility", POOR if wpa or old else NA if open_ok else
            IMPROVE if transition and not graded_personal else GOOD if modern and known_mode else UNKNOWN,
            "Legacy option: " + names(old | ({"WPA1"} if wpa else set())) if old or wpa else
            "PSK and SAE offered together." if transition else
            "No legacy option identified in this sample." if known_mode else "Not established.",
            (["wifi.wpa"] if wpa else []) + (["wifi.cipher"] if old else []) +
            (["wifi.transition"] if transition else []) or (["wifi.cipher"] if data else []),
            (*DATA_CIPHERS, "wpa_version", "akm_suites"))
        if owe and known_mode and modern:
            unsupported = True
        elif open_ok:
            cases.add("open_link")
            tip("Use authenticated link encryption where access control is required.")
        elif old or wpa:
            mixed = bool(pair & MODERN and known_mode)
            if old and not mixed:
                cases.add("obsolete_data")
            elif mixed:
                cases.add("legacy_group" if group & LEGACY else "legacy_option")
            tip("Review legacy compatibility and retire obsolete options after checking device support.")
        elif known_mode and policy == "required_missing":
            cases.add("pmf_gap")
            tip("Verify the effective PMF profile and any exceptions before changing settings.")
        elif known_mode and modern and auth_state == GOOD and (advisory or policy in {"observed", "hardening"}):
            # MFPC=0 is a project risk criterion, not a violation of the WPA2 standard.
            if methodology_version == POLICY and grade_wpa2 and bits[0] is False:
                cases.add("wpa2_no_pmf")
            else:
                cases.add("protected_link")
        else:
            incomplete = True
        if grade_wpa2 and pmf_state == IMPROVE:
            tip("Enable optional PMF on the router if supported by the deployment.")
        elif pmf_state == IMPROVE and policy == "hardening":
            tip("Consider PMF where supported. Optional WPA2 PMF alone is not a high-risk finding.")
        if wps and not informational_wps:
            tip("Confirm WPS enrolment policy separately and disable unused enrolment methods.")
        if transition:
            tip("Review whether older clients still need the PSK compatibility option.")
        if not policy_check and auth & {"PSK", "FT-PSK", "PSK-SHA256", "SAE", "FT-SAE"}:
            tip("Use a strong, unique credential. Its strength was not measured.")
        if owe:
            tip("OWE provides encryption without peer authentication. Confirm the identity requirements.")
        if ((not open_ok and privacy is not True) or ("unknown" in data | auth)
                or (known_mode and (not pair or not group or not auth))
                or (known_mode and not owe and not advisory and policy == "unknown")):
            incomplete = True
    if conflicts:
        refs = sorted({r for c in conflicts for r in c.get("variant_refs", [])})
        row("Consistency", UNKNOWN, "Conflicting fields: " + ", ".join(sorted(disputed)), refs,
            ["evidence.passive_capture"])
    connected = evidence.get("connected") or {}
    link = connected.get("connected_security") or {}
    verified = link.get("bssid_verified") is True and link.get("evidence_id") == "connected-link"
    fields = {k: link[k] for k in ("protocol", "akm", "cipher", "pmf")
              if verified and link.get(k) not in (None, "unknown")}
    if verified:
        detail = "Verified session. " + (", ".join(f"{k}={v}" for k,v in fields.items())
                                       or "Negotiated protection was not reported.")
        row("Connected security", UNKNOWN, detail, ["connected-link"], ["wifi.negotiated_connection"])
    else:
        row("Connected security", UNKNOWN if connected else NA,
            "No verified session parameters." if connected else "Outside the selected acquisition profile.", [], [])
    if not variants:
        for name in ("Protocol", "Encryption", "Authentication", "PMF", "WPS", "Legacy compatibility"):
            row(name, UNKNOWN, "No advertisement evidence.", [], [])
    if incomplete or unsupported or conflicts or len(cases) != 1:
        cases.clear()
        if unsupported:
            tip("No authentication requirement was specified for this encrypted public profile.")
        else:
            tip("Resolve missing or conflicting evidence before assigning a link risk level.")
    if not tips:
        tip("Reassess after configuration changes and verify deployment assumptions.")
    states = {r["status"] for r in rows if r["criterion"] not in ("WPS", "Connected security")}
    overall = UNKNOWN if conflicts or not variants else POOR if POOR in states else UNKNOWN if (
        incomplete or UNKNOWN in states) else IMPROVE if IMPROVE in states else GOOD
    if overall == GOOD:
        # Use the lowest verified tier across variants, never combine their suites.
        overall = FAIR if FAIR in profile_grades else GOOD if GOOD in profile_grades else EXCELLENT
    scope = "connected_only" if not variants and connected else "advertised_link"
    if not variants or not any(r["status"] in (GOOD, IMPROVE, POOR) for r in rows):
        coverage = "INSUFFICIENT"
    elif incomplete or conflicts:
        coverage = "PARTIAL"
    else:
        coverage = "SUFFICIENT"
    limits = LIMITS if variants else [
        "No advertised security profile is available for this assessment.",
        "Session details cannot establish the advertised options or overall network safety.",
        LIMITS[-1],
    ]
    # Session-only checks must never change the advertised configuration or its coverage.
    unknowns = UNKNOWNS
    if policy_check:
        unknowns = ["Actual resistance to guessing, reuse and prior exposure", *UNKNOWNS[1:]]
        row(CRITERION, GOOD if policy_check == "basic_checks_met" else IMPROVE,
            OBSERVATIONS[policy_check], ["connected-link"], [TOPIC])
    return dict(methodology_version=methodology_version, scope=scope, configuration=overall, criteria=rows,
                coverage=coverage, broader_coverage="PARTIAL" if variants or verified else "INSUFFICIENT",
                eligible=sorted(cases), recommendations=tips, limitations=limits, unknown_information=unknowns)
