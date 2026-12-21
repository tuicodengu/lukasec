"""Grade decoded settings independently of the optional language model.

Use saved AP advertisements and explicitly reported router settings. The
original AI response is kept separately for comparison.
"""
from dataclasses import dataclass

from processing.review_coverage import Coverage, coverage
from processing.technical_rules import (DATA_CIPHERS, LEGACY, WPA2, advisory_pmf, grade_wpa2_capability,
                                        known, legacy_fields, profiles, selectors)

ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


@dataclass(frozen=True)
class Review:
    risk: str
    coverage: Coverage
    guidance: tuple[str, ...]
    notes: tuple[str, ...] = ()
    excluded: bool = False
    missing: tuple[str, ...] = ()
    actions: tuple[str, ...] = ()
    profiles: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    declared: tuple[str, ...] = ()

    @property
    def headline(self):
        if self.risk == "NO_FINDINGS" and self.guidance:
            return "Có khuyến nghị"
        if self.risk == "INSUFFICIENT_EVIDENCE":
            if self.coverage.connected_only:
                return "Chỉ có dữ liệu kết nối"
            if self.coverage.conflict:
                return "Dữ liệu mâu thuẫn"
            if not self.coverage.checks[0].available:
                return "Thiếu bản tin nguồn"
            return "Thiếu dữ liệu đánh giá"
        return LABELS[self.risk]


def pmf_policy(features):
    """WIFI-PMF-001/002. Do not infer a mandatory profile from a single bit."""
    modes = set(profiles(features)) - {"wifi.wpa", "wifi.wep"}
    capable = known(features, "pmf_capable")
    required = known(features, "pmf_required")
    if (type(capable) is not bool or type(required) is not bool
            or (required and not capable) or len(modes) != 1):
        return "unknown"
    if modes <= WPA2:
        return "hardening" if not required else "observed"
    if modes == {"wifi.transition"}:
        return "unknown" if required else "observed" if capable else "required_missing"
    if modes == {"wifi.wpa3_personal"}:
        return "observed" if required else "required_missing"
    return "unknown"


def prompt_context(evidence):
    """Supply per-variant profile facts omitted by the compact LoRA projection."""
    lines = []
    for index, variant in enumerate(evidence["advertised_security"], 1):
        f = variant["features"]
        modes = ", ".join(profiles(f)) or "undetermined"
        pmf = pmf_policy(f)
        facts = [f"Profile indicators: {modes}."]
        if advisory_pmf(f):
            facts.append("For WPA2 with modern data ciphers, distinguish advertised PMF capability, a confirmed lack of capability and an unknown reading.")
        elif pmf == "observed":
            facts.append("The decoded PMF bits meet the project profile check.")
        elif pmf == "required_missing":
            facts.append("Review the missing PMF requirement for this advertised profile.")
        else:
            facts.append("PMF applicability is undetermined. Do not infer a violation.")
        legacy = legacy_fields(f)
        if legacy:
            ciphers = sorted(selectors(f, DATA_CIPHERS) & LEGACY)
            issues = (["WPA1 compatibility (wpa_version=1)"] if "wpa_version" in legacy else []) + ciphers
            facts = ["Directly observed: " + ", ".join(issues) + ".",
                     "Focus the summary, observation, reasoning and recommendation on this legacy offer. "
                     "State the legacy protocol or cipher by name. Do not discuss unrelated fields."]
        else:
            facts.append("CCMP, PSK and WPS advertisement alone are observations. "
                         "If there is no supported finding, abstain and leave findings empty.")
        lines.append(f"Variant {index}. " + " ".join(facts))
    return "\n".join(lines)


LABELS = {"NO_FINDINGS": "Chưa phát hiện rủi ro", "LOW": "Thấp", "MEDIUM": "Trung bình",
          "HIGH": "Cao", "INSUFFICIENT_EVIDENCE": "Chưa đủ bằng chứng"}
MODE_NAMES = {"wifi.wpa2_personal": "WPA2-Personal", "wifi.wpa2_enterprise": "WPA2-Enterprise",
              "wifi.wpa3_personal": "WPA3-Personal", "wifi.transition": "WPA2/WPA3 chuyển tiếp",
              "wifi.owe": "OWE", "wifi.wpa": "WPA1", "wifi.wep": "WEP"}
MODERN = {"CCMP-128", "CCMP-256", "GCMP-128", "GCMP-256"}
DECLARATIONS = {
    "admin_transport": ("Trang quản trị nội bộ", {"HTTP": "HTTP", "HTTPS": "HTTPS"}),
    "security_update_pending": ("Còn bản cập nhật bảo mật chưa cài", {True: "Có", False: "Không"}),
    "wps_pin_enabled": ("Cho phép đăng ký bằng mã PIN WPS", {True: "Có", False: "Không"}),
}


def validate_declarations(values):
    if not isinstance(values, dict):
        raise ValueError("Dữ liệu bổ sung không hợp lệ.")
    for key, value in values.items():
        if key not in DECLARATIONS or not any(type(value) is type(v) and value == v for v in DECLARATIONS[key][1]):
            raise ValueError("Chỉ chọn thông số có trong danh sách.")
    return values


def _declared_findings(values):
    """Use the existing approved administrative checks, with no inferred answers."""
    if not values:
        return []
    from secure_wave.normalization.evidence import make_evidence, snapshot_for
    from secure_wave.security.assessment import assess
    snapshot = snapshot_for(mode="advanced")
    fields = dict(values)
    if "admin_transport" in fields:
        fields.update(management_in_scope=True, admin_web_enabled=True)
    for key, value in fields.items():
        snapshot["evidence"].append(make_evidence(snapshot["target"]["target_id"], key, value,
            source="manually_provided", basis="reported", tool="Router settings"))
    return [(r["rule_id"], r["severity"]) for r in assess(snapshot)["rules"] if r["severity"]]


def review_rating(evidence, output=None, *, quality=None, declarations=None):
    """Compute the project verdict from observations, including records without AI."""
    quality = quality or {}
    state = quality.get("status") or evidence.get("assessment_context", {}).get("evidence_quality")
    variants = evidence.get("advertised_security", [])
    conflicts = {c.get("field", "").removeprefix("features.") for c in evidence.get("conflicting_evidence", [])}
    pmf_conflict = bool(conflicts & {"pmf_capable", "pmf_required", "akm_suites", "rsn_version"})
    notes, incomplete, actions, names = [], {}, [], []
    guidance = []
    reasons, levels, declared, priority_actions = [], [], [], []
    def finding(rule, level, reason, action):
        levels.append(level)
        reasons.append(rule + " · " + reason)
        priority_actions.append(action)

    if (state == "NO_EVIDENCE" or quality.get("target_observed") is False
            or quality.get("valid_advertisement_observed") is False or quality.get("advertisement_count") == 0):
        variants = []
    for variant in variants:
        f = variant["features"]
        modes = set(profiles(f))
        names.extend(MODE_NAMES[x] for x in sorted(modes) if x in MODE_NAMES)
        current = modes - {"wifi.wpa", "wifi.wep"}
        pair = selectors(f, ("pairwise_ciphers",))
        modern_option = (known(f, "privacy") is True and known(f, "rsn_version") == 1
                         and len(current) == 1 and bool(pair & MODERN))
        legacy_level = "MEDIUM" if modern_option else "HIGH"
        if "wifi.wpa" in modes:
            finding("WIFI-PROT-002", legacy_level, "Điểm truy cập còn quảng bá giao thức cũ WPA1.",
                    "Kiểm tra khả năng tương thích của thiết bị trước khi tắt WPA1 trên bộ định tuyến.")
        legacy = sorted(selectors(f, DATA_CIPHERS) & LEGACY)
        if legacy:
            finding("WIFI-ENC-001", legacy_level, "Bản tin có bộ mã hóa dữ liệu cũ " + ", ".join(legacy) + ".",
                    "Kiểm tra cấu hình mã hóa và loại bỏ các bộ mã hóa cũ nếu thiết bị hỗ trợ.")
        if "wifi.open" in modes:
            # Privacy=false alone is insufficient if protocol fields are damaged or unavailable.
            absent = all(f.get(k, {}).get("status") == "unknown" and f[k].get("reason") == "not_observed"
                         for k in ("rsn_version", "wpa_version", "security_protocol", "akm_suites",
                                   "pairwise_ciphers", "group_cipher"))
            if absent and state == "EVIDENCE_READY" and not conflicts:
                finding("WIFI-OPEN-001", "HIGH", "Bản tin cho biết mạng mở và không quảng bá mã hóa liên kết.",
                        "Kiểm tra lại chính sách mã hóa trên bộ định tuyến.")
                names.append("Mạng mở")
            else:
                incomplete["protocol"] = "Chưa xác nhận được trạng thái mã hóa của mạng mở."
            continue
        if known(f, "privacy") is not True or known(f, "rsn_version") != 1:
            incomplete["protocol"] = "Chưa xác định đầy đủ giao thức bảo vệ liên kết."
        akm = selectors(f, ("akm_suites",))
        if (len(current) != 1 or not current <= (WPA2 | {"wifi.wpa3_personal", "wifi.transition", "wifi.owe"})
                or not akm or "unknown" in akm):
            incomplete["akm_suites"] = "Kiểu xác thực còn thiếu, mâu thuẫn hoặc ngoài phạm vi hỗ trợ."
        for field, title in (("pairwise_ciphers", "mã hóa dữ liệu riêng"), ("group_cipher", "mã hóa nhóm")):
            suites = selectors(f, (field,))
            if not suites or not suites <= MODERN | LEGACY:
                incomplete[field] = "Thiếu thông tin đáng tin cậy về " + title + "."
        policy = pmf_policy(f)
        if policy == "required_missing" and not pmf_conflict and "unknown" not in akm:
            finding("WIFI-PMF-001", "MEDIUM", "Các bit PMF không đáp ứng yêu cầu của chế độ đã nhận diện.",
                    "Đối chiếu cấu hình bảo vệ khung quản lý với chế độ WPA3 đang sử dụng.")
        elif grade_wpa2_capability(f) and advisory_pmf(f):
            capable = known(f, "pmf_capable")
            if capable is None:
                incomplete["pmf"] = "Chưa xác minh được khả năng hỗ trợ PMF của router."
            elif (capable is False and not pmf_conflict and modern_option
                  and selectors(f, ("group_cipher",)) and selectors(f, DATA_CIPHERS) <= MODERN
                  and "unknown" not in akm):
                finding("WIFI-PMF-002", "MEDIUM", "Router quảng bá WPA2 nhưng không hỗ trợ PMF trong cấu hình này.",
                        "Cân nhắc bật PMF tùy chọn nếu router hỗ trợ.")
        elif policy == "unknown" and current != {"wifi.owe"} and not advisory_pmf(f):
            incomplete["pmf"] = "Chưa đủ thông tin nhất quán để đối chiếu yêu cầu PMF."
        if known(f, "wps_advertisement") is True:
            notes.append("WIFI-WPS-002 · Có quảng bá WPS. Bản tin không xác nhận trạng thái mã PIN.")
            if "wps_pin_enabled" not in (declarations or {}):
                guidance.append("WPS")
                actions.append("Kiểm tra trạng thái WPS trong phần quản trị và tắt nếu không sử dụng.")

    report = coverage(evidence, quality, state, variants, conflicts, names, incomplete)
    missing = report.gaps
    values = validate_declarations({} if declarations is None else declarations)
    for key, value in values.items():
        title, options = DECLARATIONS[key]
        declared.append(title + " · " + options[value])
    explanations = {
        "WIFI-ADMIN-001": ("Trang quản trị nội bộ dùng HTTP.", "Dùng HTTPS cho trang quản trị nếu được hỗ trợ."),
        "WIFI-ADMIN-002": ("Có bản cập nhật bảo mật đang chờ.", "Lên lịch cài bản cập nhật theo hướng dẫn của nhà sản xuất."),
        "WIFI-WPS-001": ("Chế độ đăng ký bằng mã PIN WPS đang bật.", "Tắt đăng ký bằng mã PIN WPS khi không cần thiết."),
    }
    for rule, level in _declared_findings(values):
        reason, action = explanations[rule]
        finding(rule, level, "Theo khai báo của bạn, " + reason[0].lower() + reason[1:], action)
    risk = max(levels, key=ORDER.get, default="INSUFFICIENT_EVIDENCE" if missing else "NO_FINDINGS")
    if report.connected_only:
        actions.append("Xem phần Kết nối trong thẻ Tiêu chí. Nếu có hồ sơ chứa bản tin quảng bá của cùng phiên, hãy đối chiếu hồ sơ đó. Chạy lại AI trên dữ liệu này không bổ sung được bản tin.")
    elif missing:
        actions.append("Mở thẻ Tiêu chí để xem mục còn thiếu và đối chiếu với hồ sơ gốc. Chỉ khai báo các cài đặt bạn đã xác nhận.")
    actions = priority_actions + actions
    if not actions:
        actions.append("Duy trì cấu hình hiện tại và kiểm tra định kỳ các bản cập nhật của bộ định tuyến.")
    by_id = {v["evidence_id"]: v["features"] for v in variants}
    excluded = any(item.get("category") == "pmf" and (pmf_conflict or not item.get("evidence_refs")
                   or any(pmf_policy(by_id.get(ref, {})) != "required_missing" for ref in item["evidence_refs"]))
                   for item in (output or {}).get("findings", []))
    def unique(items):
        return tuple(dict.fromkeys(items))

    return Review(risk=risk, coverage=report, guidance=unique(guidance), notes=unique(notes), excluded=excluded, missing=unique(missing),
                  actions=unique(actions), profiles=unique(names), reasons=unique(reasons),
                  declared=unique(declared))
