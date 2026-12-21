"""Versioned assessment policy included in the model input."""

VERSION = "1.1.0"
RUBRIC = {
    "version": VERSION,
    "dimensions": ["advertised protocol and profile", "advertised AKM and cipher suites",
                   "management-frame protection", "legacy compatibility", "WPS evidence",
                   "risk scenario and applicability", "evidence coverage and uncertainty",
                   "conditional improvements"],
    "risk_levels": {
        "LOW": "Evidence supports a bounded minor configuration concern in the assessed scope. "
               "A modern protocol or absence of observed faults alone never establishes LOW.",
        "MEDIUM": "An observed configuration weakness materially reduces an applicable protection "
                  "under a plausible, stated scenario with bounded impact.",
        "HIGH": "Direct evidence establishes a serious applicable protection gap with a plausible, "
                "stated exposure and substantial impact within scope.",
    },
    "abstention": "Use INSUFFICIENT_EVIDENCE if no risk level is supported. Report coverage separately. "
                  "Never infer credential quality, firmware, PIN enrolment or client negotiation from Beacon.",
    "risk_basis": "Project policy informed by NIST SP 800-30 Rev. 1 tasks 2-4 through 2-6. "
                  "State likelihood and impact assumptions; these labels do not quantify risk.",
}

# Input envelope versions describe acquisition. Policy versions evolve independently.
ARCHIVED_RUBRIC = RUBRIC
PREVIOUS_POLICY = "2.0.0"
PREVIOUS_RUBRIC = {
    "version": PREVIOUS_POLICY,
    "dimensions": ["configuration by mechanism", "bounded scenario likelihood and impact",
                   "scope-specific evidence coverage", "unverified controls and limitations"],
    "risk_levels": {
        "LOW": "A consistent authenticated profile, modern data ciphers and applicable PMF checks support limited residual link exposure under stated assumptions. No weakness is required.",
        "MEDIUM": "A confirmed compatibility or profile gap permits a plausible conditional loss of protection with a bounded effect.",
        "HIGH": "Direct evidence of absent or obsolete data protection and plausible use with substantial link impact. State the exposure condition.",
    },
    "abstention": "Use INSUFFICIENT_EVIDENCE for contradictions, incomplete prerequisites or an unsupported scenario. Missing facts are unknown, never a severity.",
    "risk_basis": "Project qualitative policy informed by NIST SP 800-30 Rev.1 tasks 2-4 to 2-6. Assess only the sampled link offer. No whole-network assurance.",
}

ADVISORY_PMF_POLICY = "2.1.0"
ADVISORY_PMF_RUBRIC = {
    **PREVIOUS_RUBRIC,
    "version": ADVISORY_PMF_POLICY,
    "risk_levels": {
        **PREVIOUS_RUBRIC["risk_levels"],
        "LOW": "A consistent authenticated profile and modern data ciphers support limited residual link exposure under stated assumptions. Check mandatory management protection where applicable. Optional WPA2 PMF and USB readings are informational.",
    },
}

WPS_POLICY = "2.2.0"
WPS_RUBRIC = {
    **ADVISORY_PMF_RUBRIC,
    "version": WPS_POLICY,
    "risk_levels": {
        **ADVISORY_PMF_RUBRIC["risk_levels"],
        "HIGH": "Require direct evidence of absent or obsolete data protection and plausible use with substantial link impact. WPS advertisements and setup flags alone never establish an incident or raise link risk.",
    },
}
CAPABILITY_POLICY = "2.3.0"
CAPABILITY_RUBRIC = {
    **WPS_RUBRIC,
    "version": CAPABILITY_POLICY,
    "risk_levels": {
        **WPS_RUBRIC["risk_levels"],
        "LOW": "A consistent authenticated profile and modern data ciphers support limited residual link exposure under stated assumptions. Check mandatory management protection where applicable. WPA2-Personal PMF capability affects the configuration grade only. USB readings do not grade the router.",
    },
}
POLICY = "2.4.0"
RUBRIC = {
    **CAPABILITY_RUBRIC,
    "version": POLICY,
    "risk_levels": {
        **CAPABILITY_RUBRIC["risk_levels"],
        "LOW": "A consistent authenticated profile with modern data ciphers and a matching PMF configuration supports limited residual link exposure. WPA2 PMF may be optional or required.",
        "MEDIUM": "A confirmed legacy option alongside modern protection, obsolete group protection, WPA2 without advertised PMF capability, or a WPA3 PMF mismatch supports a bounded conditional exposure. Missing readings are not negative observations.",
    },
}
RUBRICS = {r["version"]: r for r in (PREVIOUS_RUBRIC, ADVISORY_PMF_RUBRIC, WPS_RUBRIC, CAPABILITY_RUBRIC, RUBRIC)}
