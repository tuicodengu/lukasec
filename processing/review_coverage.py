"""Explain completeness of a saved record. No device access or risk scoring."""
from dataclasses import dataclass

from processing.technical_rules import advisory_pmf, grade_wpa2_capability, known, selectors


@dataclass(frozen=True)
class Criterion:
    title: str
    detail: str
    available: bool
    applicable: bool = True


@dataclass(frozen=True)
class Coverage:
    checks: tuple[Criterion, ...]
    connected_only: bool
    conflict: bool
    link_fields: tuple[str, ...]
    verified_link: bool
    held_during_sample: bool

    @property
    def count(self):
        return sum(c.available and c.applicable for c in self.checks)

    @property
    def total(self):
        return sum(c.applicable for c in self.checks)

    @property
    def gaps(self):
        if not self.checks[0].available:
            return [self.checks[0].detail]
        return [c.detail for c in self.checks if c.applicable and not c.available]


FIELDS = {"privacy": "cờ bảo vệ liên kết", "beacon_interval_tu": "chu kỳ bản tin",
          "rsn_version": "phiên bản RSN", "wpa_version": "phiên bản WPA",
          "group_cipher": "mã hóa nhóm", "pairwise_ciphers": "mã hóa riêng",
          "akm_suites": "kiểu xác thực", "pmf_capable": "hỗ trợ PMF", "pmf_required": "yêu cầu PMF",
          "wps_advertisement": "thông tin WPS", "channel": "kênh",
          "wpa_group_cipher": "mã hóa nhóm WPA", "wpa_pairwise_ciphers": "mã hóa riêng WPA",
          "wpa_akm_suites": "xác thực WPA"}
QUALITY_TEXT = {
    "Untruncated, well-formed target frames": "Bản ghi có bản tin lỗi hoặc bị cắt.",
    "Observed channel does not match selected target channel; refresh scan": "Kênh đã ghi và kênh đã chọn khác nhau.",
    "Security Information Elements not observed": "Bản ghi thiếu trường mô tả cấu hình bảo vệ.",
}


def quality_detail(item):
    if item in QUALITY_TEXT:
        return QUALITY_TEXT[item]
    field = item.removeprefix("Unrecognized suite in ")
    if field in FIELDS:
        return "Thiếu hoặc chưa đọc được " + FIELDS[field] + "."
    return "Bản ghi thiếu thông tin về chất lượng dữ liệu."


def _names(features, field):
    return ", ".join(sorted({name for f in features for name in selectors(f, (field,))}))


def coverage(evidence, quality, state, variants, conflicts, profiles, incomplete):
    """Count each topic once across all variants, even if repeated many times."""
    link = (evidence.get("connected") or {}).get("connected_security") or {}
    verified = link.get("bssid_verified") is True
    link_fields = tuple(name for key, name in (("protocol", "giao thức"), ("akm", "xác thực"),
                        ("cipher", "mã hóa"), ("pmf", "PMF")) if verified and link.get(key) is not None)
    only = not variants and verified and not evidence.get("advertised_security")
    issues = list(dict.fromkeys(quality_detail(v) for v in (quality.get("missing") or []) if isinstance(v, str)))
    if quality.get("missing") and not issues:
        issues.append("Danh sách mục còn thiếu không hợp lệ.")
    expected = quality.get("advertisement_count")
    counts = [v.get("observation_count") for v in variants]
    counted = bool(counts) and all(type(c) is int and c > 0 for c in counts)
    if (quality.get("variant_count", len(variants)) != len(variants)
            or (expected is not None and (not counted or expected != sum(counts)))
            or any("observation_count" in v for v in variants) and not counted):
        issues.append("Số bản tin hoặc số cấu hình giữa các phần của hồ sơ không khớp.")
    context = (evidence.get("assessment_context") or {}).get("evidence_quality")
    if context and state and context != state:
        issues.append("Trạng thái chất lượng trong hồ sơ và dữ liệu phân tích khác nhau.")
    conflict = bool(conflicts or quality.get("conflict_count"))
    if state != "EVIDENCE_READY" and not issues and not conflict:
        issues.append("Hồ sơ chưa xác nhận chất lượng bản tin.")
    if variants:
        source = (f"{sum(counts)} bản tin · " if counted else "") + f"{len(variants)} cấu hình được ghi nhận."
    elif only:
        source = "Hồ sơ có dữ liệu kết nối nhưng không có bản tin quảng bá để đánh giá cấu hình."
    else:
        source = "Chưa có bản tin quảng bá hợp lệ của điểm truy cập."
    named = ", ".join(sorted({FIELDS[c] for c in conflicts if c in FIELDS}))
    difference = "Dữ liệu mâu thuẫn" + (" về " + named if named else "") + "."
    checks = [Criterion("Nguồn dữ liệu", source, bool(variants))]

    def add(title, value, gap, applicable=True):
        if not variants:
            checks.append(Criterion(title, "Chưa thể đối chiếu.", False))
        elif not applicable:
            checks.append(Criterion(title, "Không áp dụng cho chế độ này.", False, False))
        else:
            checks.append(Criterion(title, gap or value, not gap))
    add("Chất lượng hồ sơ", "Các kiểm tra chất lượng đã hoàn tất.", " ".join(issues))
    add("Tính nhất quán", "Không có mâu thuẫn được ghi nhận.", difference if conflict else "")
    fs = [v["features"] for v in variants]
    open_only = bool(fs) and all(known(f, "privacy") is False and known(f, "rsn_version") is None
                                 and known(f, "wpa_version") is None for f in fs)
    add("Giao thức", ", ".join(dict.fromkeys(profiles)) or "Chưa xác định", incomplete.get("protocol"))
    for key, title in (("akm_suites", "Kiểu xác thực"), ("pairwise_ciphers", "Mã hóa riêng"),
                       ("group_cipher", "Mã hóa nhóm")):
        add(title, _names(fs, key), incomplete.get(key), not open_only)
    pmf = set()
    for f in fs:
        if advisory_pmf(f) and not grade_wpa2_capability(f):
            continue
        capable, required = known(f, "pmf_capable"), known(f, "pmf_required")
        if capable is True:
            pmf.add({True: "Bắt buộc", False: "Tùy chọn", None: "Có hỗ trợ"}[required])
        else:
            pmf.add("Không quảng bá PMF" if capable is False else "Chưa xác minh")
    add("Bảo vệ khung quản lý", ", ".join(sorted(pmf)), incomplete.get("pmf"),
        bool(pmf) and not open_only and set(profiles) != {"OWE"})
    return Coverage(tuple(checks), only, conflict, link_fields, verified,
                    verified and link.get("stability") == "held_during_sample")
