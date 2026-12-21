"""Short Vietnamese reading view of existing evidence. No new risk decisions."""
from tkinter import ttk

from gui.components import DocumentView
from gui.design import FONT, INK
from gui.vietnamese import SCENARIOS, label as vi, observation
from processing.advertisement_review import LEGACY
from processing.technical_rules import AKMS, known, selectors
from processing.passphrase_policy import CRITERION, PERSONAL_AKMS
from processing.scoped_assessment import ABSTAIN


def single_value(rows, name):
    values = {r["observation"] for r in rows if r["criterion"] == name}
    if len(values) > 1 or any(v.startswith("Conflicting observations") for v in values):
        return "Có khác biệt"
    return next(iter(values), "")


PMF_LABELS = {
    "capable=true, required=true": "Bắt buộc",
    "capable=true, required=false": "Tùy chọn",
    "capable=false, required=false": "Không quảng bá PMF",
    "capable=true, required=unknown": "Có hỗ trợ, chưa rõ có bắt buộc",
    "capable=false, required=unknown": "Không quảng bá PMF",
    "capable=false, required=true": "Thông số mâu thuẫn",
    "Outside this profile.": "Không áp dụng",
    "Có khác biệt": "Có khác biệt",
}


def wps_reading(ledger, evidence=None):
    """Describe the sample, never infer that PIN enrollment is enabled or an incident occurred."""
    reports = {r["observation"] for r in ledger["criteria"] if r["criterion"] == "WPS"}
    features = [item["features"] for item in (evidence or {}).get("advertised_security", [])]
    if any(s.startswith("Conflicting observations") for s in reports):
        return "Thông tin WPS mâu thuẫn", "Cần đối chiếu các bản tin. Mâu thuẫn chưa đủ để kết luận có sự cố."
    if any(s.startswith("WPS advertised.") for s in reports):
        if any(known(f, "wps_ap_setup_locked") is True for f in features):
            return "Phát hiện WPS", "Router báo khóa thiết lập WPS. Cần đối chiếu nhật ký để biết nguyên nhân."
        return "Phát hiện WPS", "Quảng bá WPS không làm tăng mức rủi ro. Bản tin chưa xác nhận PIN đang bật hay có đăng ký trái phép."
    if reports == {"WPS not observed in the sample."}:
        return "Không ghi nhận WPS", "Các bản tin đã thu chưa đủ để kết luận router đã tắt WPS."
    return "Thiếu dữ liệu WPS", "Chưa có bản tin đủ thông tin để kiểm tra WPS."


def key_facts(ledger, evidence):
    """Collapse repeated observations without merging settings across distinct variants."""
    variants = evidence.get("advertised_security", [])
    if not variants:
        return []
    rows = ledger["criteria"]
    protocol = single_value(rows, "Protocol")
    auth = single_value(rows, "Authentication")
    encryption = single_value(rows, "Encryption")
    if protocol == "No reliable profile identification.":
        protocol = "Chưa xác định"
    if auth == "No Wi-Fi access authentication.":
        auth = "Không yêu cầu"
    elif auth.startswith("OWE."):
        auth = "OWE · Không xác thực danh tính"
    if encryption == "No link encryption.":
        encryption = "Không mã hóa"
    elif encryption != "Có khác biệt":
        f = variants[0]["features"]
        separate = selectors(f, ("pairwise_ciphers",))
        group = selectors(f, ("group_cipher",))
        legacy = selectors(f, ("wpa_pairwise_ciphers", "wpa_group_cipher"))
        def fmt(items):
            return ", ".join(vi(v) for v in sorted(items)) or "Chưa rõ"
        if separate == group:
            encryption = fmt(separate)
        else:
            encryption = f"Riêng · {fmt(separate)}\nNhóm · {fmt(group)}"
        if legacy and legacy != separate:
            encryption = (encryption + "\n" if separate or group else "") + "WPA · " + fmt(legacy)
    return [("Chuẩn bảo mật", observation(protocol)), ("Xác thực", observation(auth)),
            ("Mã hóa", encryption)]


def verified_usb_link(evidence):
    session = evidence.get("connected") or {}
    link = session.get("connected_security") or {}
    if (session.get("status") != "completed" or session.get("outcome") != "verified"
            or link.get("bssid_verified") is not True or link.get("source") != "local_connection"
            or link.get("authentication") != "accepted_for_sample"
            or link.get("evidence_id") != "connected-link" or link.get("stability") != "held_during_sample"):
        return None
    return link


def usb_pmf(link):
    """Display an observation only. A session cannot establish the adapter's capabilities."""
    if link.get("protocol") in ("Open", "WPA"):
        return "Không áp dụng"
    if link.get("pmf") is True:
        return "Đang dùng"
    if link.get("pmf") is False:
        return "Không dùng"
    return "Chưa xác minh"


def usb_summary(evidence):
    if not verified_usb_link(evidence):
        return []
    return [("Phiên kết nối USB", "heading"),
            ("USB đã kết nối đúng điểm truy cập và duy trì kết nối trong thời gian kiểm tra.", "body")]


def link_summary(ledger, evidence):
    """Describe advertised mechanisms. Never infer a negotiated client configuration."""
    rows = ledger["criteria"]
    facts = dict(key_facts(ledger, evidence))
    if not facts:
        return "Chưa thu được bản tin quảng bá về cấu hình bảo mật Wi-Fi."
    protocol = single_value(rows, "Protocol")
    auth = single_value(rows, "Authentication")
    if protocol == "Traditional Open":
        return "Mạng mở, không yêu cầu xác thực và không mã hóa dữ liệu trên liên kết Wi-Fi."
    if protocol == "Có khác biệt":
        return "Chưa xác định được một cấu hình bảo mật chung cho các bản tin đã thu."

    lines = []
    if protocol == "WPA2/WPA3 Transition":
        lines.append("Mạng hỗ trợ cả WPA2 và WPA3 ở chế độ chuyển tiếp.")
    elif protocol and protocol != "No reliable profile identification.":
        lines.append("Mạng hỗ trợ " + facts["Chuẩn bảo mật"].replace(", ", " và ") + ".")
    else:
        lines.append("Chưa xác định được chuẩn bảo mật từ các bản tin đã thu.")

    if auth.startswith("OWE."):
        lines.append("Thiết bị không cần mật khẩu để thiết lập liên kết mã hóa.")
    elif auth not in ("", "unknown", "Có khác biệt", "No Wi-Fi access authentication."):
        method = {"PSK": "khóa dùng chung (PSK)", "SAE": "SAE", "PSK, SAE": "PSK hoặc SAE"}.get(auth, observation(auth))
        if protocol == "No reliable profile identification.":
            lines.append(f"Đã ghi nhận phương thức xác thực bằng {method}.")
        elif "WPA1" in protocol and "WPA2" in protocol:
            lines.append(f"Chế độ WPA2 xác thực bằng {method}.")
        elif protocol == "WPA2/WPA3 Transition" and auth == "PSK, SAE":
            lines[-1] = "Mạng hỗ trợ WPA2 với PSK và WPA3 với SAE ở chế độ chuyển tiếp."
        else:
            lines[-1] = lines[-1].removesuffix(".") + f", xác thực bằng {method}."

    if facts["Mã hóa"] != "Có khác biệt":
        features = evidence["advertised_security"][0]["features"]
        pair = selectors(features, ("pairwise_ciphers",))
        group = selectors(features, ("group_cipher",))
        legacy = selectors(features, ("wpa_pairwise_ciphers", "wpa_group_cipher"))

        def names(values):
            return " hoặc ".join(sorted(values))

        if pair and pair == group and "unknown" not in pair:
            lines.append(f"{names(pair)} mã hóa cả dữ liệu riêng và dữ liệu nhóm.")
        else:
            for kind, ciphers in (("riêng", pair), ("nhóm", group)):
                if ciphers and "unknown" not in ciphers:
                    lines.append(f"Dữ liệu {kind} dùng {names(ciphers)}.")
        if legacy and "unknown" not in legacy and (legacy != pair or legacy != group):
            lines.append(f"Bộ mã WPA được quảng bá là {names(legacy)}.")
    return " ".join(lines)


def observed_gaps(ledger, evidence):
    """Give actionable guidance only for weaknesses confirmed in the same profile."""
    rows = ledger["criteria"]
    mode = single_value(rows, "Protocol")
    if mode == "Traditional Open":
        return ["Bật WPA2 với CCMP hoặc WPA3 để giảm nguy cơ dữ liệu bị lộ. Đặt mật khẩu riêng cho mạng này."]
    if mode == "Có khác biệt":
        return []

    variants = {v["evidence_id"]: v["features"] for v in evidence.get("advertised_security", [])}
    gaps = []
    for row in rows:
        name = row["criterion"]
        if row["status"] not in {"NEEDS_IMPROVEMENT", "POOR"} or single_value(rows, name) == "Có khác biệt":
            continue
        if name == "PMF":
            if mode in ("WPA2-Personal", "WPA2-Enterprise"):
                gaps.append("Nếu router cho phép, hãy bật PMF tùy chọn. Sau đó, kiểm tra lại kết nối của các thiết bị cũ.")
            elif "Transition" in mode:
                gaps.append("Kiểm tra xem router có hỗ trợ PMF cho thiết bị kết nối bằng WPA3 không.")
            elif "WPA3-Personal" in mode:
                gaps.append("Đặt PMF ở chế độ bắt buộc cho WPA3-Personal. Quét lại để xác nhận thay đổi.")
        elif name == "Authentication" and row["observation"].startswith("OWE."):
            gaps.append("OWE không xác thực danh tính điểm truy cập. Hãy kiểm tra yêu cầu xác thực của mạng.")
        elif name == "Legacy compatibility" and row["observation"].startswith("Legacy option: "):
            # Keep the old protocol and its ciphers together in a single recommendation.
            for ref in row["evidence_refs"]:
                features = variants.get(ref, {})
                pair = selectors(features, ("pairwise_ciphers", "wpa_pairwise_ciphers")) & LEGACY
                group = selectors(features, ("group_cipher", "wpa_group_cipher")) & LEGACY
                names = ", ".join(sorted(pair | group))
                if "WPA1" in row["observation"]:
                    old = "WPA1" + (f" và {names}" if names else "")
                    if "WPA2" in mode or "WPA3" in mode:
                        gaps.append(f"Kiểm tra thiết bị nào còn cần {old} trước khi tắt chế độ cũ. Thử kết nối lại từng thiết bị sau khi đổi.")
                    else:
                        gaps.append(f"Chuyển từ {old} sang WPA2 với CCMP hoặc WPA3. Kiểm tra khả năng tương thích của thiết bị trước khi đổi.")
                elif names:
                    target = "riêng và nhóm" if pair and group else "nhóm" if group else "riêng"
                    gaps.append(f"Thay {names} bằng CCMP hoặc GCMP cho dữ liệu {target}.")
    return list(dict.fromkeys(gaps))


def has_unrecorded_passphrase(ledger, evidence):
    """Show the missing check on old personal sessions without modifying the saved report."""
    if any(row["criterion"] == CRITERION for row in ledger["criteria"]):
        return False
    session = evidence.get("connected") or {}
    link = session.get("connected_security") or {}
    if (session.get("status") != "completed" or session.get("outcome") != "verified"
            or link.get("bssid_verified") is not True or link.get("protocol") == "Open"):
        return False
    if link.get("akm") is not None:
        return link["akm"] in PERSONAL_AKMS
    # Advertising a personal AKM justifies a placeholder, never a password verdict.
    return any(selectors(item["features"], AKMS) & PERSONAL_AKMS
               for item in evidence.get("advertised_security", []))


def risk_explanation(report, evidence, reference=None, quality=None, *, summary=False):
    """Explain an abstention without inferring severity from missing information."""
    if not report or (not reference and report["overall_risk"] != ABSTAIN):
        return ""
    if reference and reference.scenario:
        condition = SCENARIOS[reference.scenario][1]
        return (f"Theo tiêu chí của LukaSec, rủi ro liên kết ở mức {vi(reference.level).lower()} "
                f"nếu {condition[0].lower()}{condition[1:]}")
    if reference:
        # Missing fields are listed in the criteria, not causes of the rating.
        return " ".join(dict.fromkeys(reason.partition(" · ")[2] or reason for reason in reference.reasons))

    def field_names(fields):
        labels = dict.fromkeys(fields)
        return ", ".join(s if s[:2].isupper() else s[:1].lower() + s[1:] for s in labels)

    if conflicts := evidence.get("conflicting_evidence"):
        names = {"pmf_required": "yêu cầu dùng PMF", "pmf_capable": "khả năng hỗ trợ PMF"}
        fields = [item["field"].removeprefix("features.") for item in conflicts]
        return ("Các bản tin mâu thuẫn về " + field_names(names.get(key, vi(key)) for key in fields)
                + ". Hãy quét lại đúng điểm truy cập.")
    if not evidence.get("advertised_security"):
        return "Thiếu bản tin quảng bá của mạng. Hãy kiểm tra kênh Wi-Fi và thu lại dữ liệu."
    missing = (quality or {}).get("missing", [])
    if "Observed channel does not match selected target channel; refresh scan" in missing:
        return "Kênh thu được khác với kênh đã chọn. Hãy quét lại Wi-Fi và chọn đúng điểm truy cập."
    if "Untruncated, well-formed target frames" in missing:
        return "Một số bản tin bị thiếu hoặc sai định dạng. Hãy thu lại dữ liệu trong thời gian dài hơn."
    if "Security Information Elements not observed" in missing:
        if summary:
            return "Bản tin thu được chưa cho biết router dùng cơ chế bảo mật nào. Hãy quét lại đúng điểm truy cập."
        return "Chưa đọc được cấu hình bảo mật từ bản tin quảng bá. Hãy thu thêm dữ liệu của mạng."
    if any(row["criterion"] == "Protocol" and row["observation"] == "OWE" for row in report["criteria"]):
        if summary:
            return "Cần biết mạng có yêu cầu xác thực danh tính hay không. Nếu có, chỉ mã hóa đường truyền sẽ không đủ để nhận diện đúng điểm truy cập."
        return "OWE mã hóa dữ liệu nhưng không xác thực điểm truy cập. Cần biết mạng có yêu cầu xác thực danh tính hay không."
    if any(row["criterion"] == "PMF" and row["status"] == "UNKNOWN"
           and row["observation"] == "capable=false, required=true" for row in report["criteria"]):
        return "Router yêu cầu PMF nhưng lại báo không hỗ trợ. Hãy kiểm tra cấu hình và quét lại."
    names = [name.removeprefix("Unrecognized suite in ") for name in missing]
    fields = [vi(name) for name in names if vi(name) != name]
    if not fields:
        fields = [vi(row["criterion"]) for row in report["criteria"] if row["status"] == "UNKNOWN"
                  and row["criterion"] in {"Protocol", "Encryption", "Authentication", "PMF"}]
    if fields:
        if summary and set(names) <= {"pmf_capable", "pmf_required", "akm_suites", "group_cipher",
                                     "pairwise_ciphers", "privacy", "rsn_version", "wpa_version"}:
            return "Thiếu thông số cần thiết để đối chiếu với tiêu chí. Hãy quét lại đúng điểm truy cập để thu thêm bản tin."
        if len(fields) > 2:
            return "Chưa xác minh được cấu hình bảo mật. Hãy thu thêm bản tin của điểm truy cập."
        return "Chưa xác minh được " + field_names(fields) + ". Hãy quét lại đúng điểm truy cập."
    return "Chưa đủ căn cứ để chọn một mức rủi ro. Hãy đối chiếu các thông số trong thẻ Tiêu chí."


def summary_criteria(ledger, evidence):
    """Summarize grades here. The adjacent panel already shows the raw settings."""
    if not evidence.get("advertised_security"):
        return [("Chưa thu được bản tin quảng bá của router.", "body")]
    rows = ledger["criteria"]

    def reading(name):
        seen = single_value(rows, name)
        states = {r["status"] for r in rows if r["criterion"] == name}
        state = next(iter(states)) if len(states) == 1 and seen != "Có khác biệt" else "UNKNOWN"
        return state, seen

    groups = {}
    for name in ("Protocol", "Encryption", "Authentication"):
        state, _ = reading(name)
        groups.setdefault(state, []).append(vi(name).lower())
    pmf_state, pmf = reading("PMF")
    if pmf_state == "UNKNOWN" and pmf not in PMF_LABELS:
        groups.setdefault("UNKNOWN", []).append("PMF của router")
    legacy_state, legacy = reading("Legacy compatibility")
    old = legacy.removeprefix("Legacy option: ").rstrip(".") if legacy_state == "POOR" else ""
    items = []
    for state, label, tag in (("GOOD", "Đạt", "criterion"), ("POOR", "Không đạt", "risk"),
                              ("NEEDS_IMPROVEMENT", "Cần cải thiện", "review"),
                              ("UNKNOWN", "Chưa xác minh", "criterion")):
        if fields := groups.get(state):
            names = " và ".join(filter(None, (", ".join(fields[:-1]), fields[-1])))
            detail = f" ({old})" if old and state == "POOR" else ""
            items.append((f"{label}  ·  {names[0].upper()}{names[1:]}{detail}", tag))
    if old and "POOR" not in groups:
        items.append(("Cơ chế cũ  ·  " + old, "risk"))

    if pmf_state == "NEEDS_IMPROVEMENT":
        limit = "PMF của router"
        if pmf.startswith("capable=false"):
            limit = "Router không quảng bá PMF"
        elif pmf == "capable=true, required=false":
            limit = "Router chưa bắt buộc dùng PMF"
        items.append(("Điểm hạn chế  ·  " + limit, "review"))
    elif pmf_state not in ("NOT_APPLICABLE", "INFORMATIONAL") and pmf in PMF_LABELS:
        items.append(("PMF của router  ·  " + PMF_LABELS[pmf], "criterion"))

    return items


def _data_cipher(evidence):
    """Use a family name only if it describes both kinds of traffic in every profile."""
    families = {cipher.partition("-")[0]
                for variant in evidence["advertised_security"]
                for cipher in selectors(variant["features"], ("pairwise_ciphers", "group_cipher"))}
    if families in ({"CCMP"}, {"GCMP"}):
        return next(iter(families))
    return "bộ mã hiện đại"


def protection_reason(ledger, evidence):
    """Explain the displayed configuration independently of the AI and the USB session."""
    rows = ledger["criteria"]
    mode = single_value(rows, "Protocol")
    grade = ledger["configuration"]
    if grade == "POOR":
        if mode == "Traditional Open":
            return "Mạng mở cho phép kết nối mà không cần xác thực. Liên kết giữa thiết bị và router không mã hóa dữ liệu."
        legacy = single_value(rows, "Legacy compatibility")
        if legacy.startswith("Legacy option: "):
            options = legacy.removeprefix("Legacy option: ").rstrip(".").split(", ")
            if "WPA1" in options:
                options.remove("WPA1")
                if options:
                    return (f"Router cho phép WPA1 và bộ mã {', '.join(options)}. "
                            "Các cơ chế này đã lỗi thời nên không đáp ứng tiêu chí bảo vệ dữ liệu của LukaSec.")
                return ("Router vẫn cho phép WPA1, một chuẩn bảo mật đã lỗi thời. "
                        "LukaSec xét cả lựa chọn yếu nhất mà thiết bị có thể sử dụng.")
            return (f"Router vẫn cho phép dùng bộ mã lỗi thời {', '.join(options)}. "
                    "Tiêu chí mã hóa yêu cầu cả dữ liệu riêng và dữ liệu nhóm đều dùng bộ mã hiện đại.")
        return "Ít nhất một cấu hình cho phép kết nối không mã hóa hoặc dùng cơ chế bảo mật cũ."

    if grade == "NEEDS_IMPROVEMENT":
        if mode == "OWE":
            return "OWE mã hóa dữ liệu nhưng không xác thực danh tính điểm truy cập. Thiết bị chưa thể dựa vào OWE để xác nhận mình đã chọn đúng mạng."
        if mode in ("WPA2-Personal", "WPA2-Enterprise"):
            return (f"WPA2 dùng {_data_cipher(evidence)} để bảo vệ dữ liệu. Cấu hình hiện tại của router "
                    "chưa hỗ trợ PMF, cơ chế giúp thiết bị xác minh một số thông điệp quản lý Wi-Fi.")
        if mode == "WPA2/WPA3 Transition":
            return "Router cho phép cả WPA2 và WPA3 nhưng chưa hỗ trợ PMF. Thiết bị chọn WPA3 cần cơ chế này để bảo vệ khung quản lý."
        if mode == "WPA3-Personal candidate":
            return "WPA3 yêu cầu PMF để bảo vệ các khung quản lý quan trọng. Router chỉ quảng bá WPA3-Personal nhưng chưa bắt buộc thiết bị dùng PMF."
        return "Có cấu hình chưa đáp ứng yêu cầu về xác thực hoặc bảo vệ khung quản lý."

    cipher = _data_cipher(evidence)
    if grade == "EXCELLENT":
        return (f"Router chỉ cho phép WPA3-Personal, xác thực bằng SAE và mã hóa dữ liệu bằng {cipher}. "
                "Mọi thiết bị kết nối đều bắt buộc dùng PMF để bảo vệ các khung quản lý quan trọng.")
    if mode == "WPA2/WPA3 Transition":
        return (f"Cả WPA2 và WPA3 đều mã hóa dữ liệu bằng {cipher}. Router vẫn cho phép thiết bị cũ dùng WPA2 "
                "với PMF tùy chọn, còn kết nối WPA3 phải dùng PMF.")
    if mode in ("WPA2-Personal", "WPA2-Enterprise"):
        pmf = single_value(rows, "PMF")
        detail = {
            "capable=true, required=true": "Router hỗ trợ PMF và yêu cầu mọi thiết bị dùng cơ chế này.",
            "capable=true, required=false": "Router hỗ trợ PMF nhưng cho phép thiết bị cũ kết nối mà không dùng PMF.",
        }.get(pmf, "Router hỗ trợ PMF để bảo vệ các khung quản lý quan trọng.")
        return f"WPA2 yêu cầu xác thực và dùng {cipher} cho cả dữ liệu riêng lẫn dữ liệu nhóm. {detail}"
    return "Các cấu hình đã xác minh đều có xác thực và mã hóa hiện đại, không có tùy chọn bảo mật cũ."


# These sentences describe the consequence of the selected scenario, not a new rating.
RISK_REASONS = {
    "protected_link": ("Nếu khóa đủ mạnh, người ngoài khó đọc hoặc sửa dữ liệu đã mã hóa. "
                       "Đánh giá này chỉ xét liên kết Wi-Fi, chưa xét phần mềm và tài khoản quản trị của router."),
    "open_link": ("Người trong vùng phủ sóng có thể đọc nội dung mà ứng dụng gửi dưới dạng rõ. "
                  "Các ứng dụng dùng HTTPS vẫn có lớp mã hóa riêng."),
    "obsolete_data": ("Thiết bị không có lựa chọn mã hóa hiện đại thay thế. "
                      "Dữ liệu nhạy cảm có thể bị đọc hoặc sửa trái phép nếu chỉ dựa vào lớp Wi-Fi."),
    "legacy_option": ("Thiết bị vẫn có thể dùng cơ chế mạnh hơn. Mức độ ảnh hưởng phụ thuộc vào "
                      "việc thiết bị có chọn phương thức cũ khi kết nối hay không."),
    "legacy_group": ("Bộ mã cũ có thể làm lộ dữ liệu gửi theo nhóm. "
                     "Nguy cơ này thấp hơn đối với dữ liệu riêng được bảo vệ bằng bộ mã hiện đại."),
    "pmf_gap": ("Thiết bị yêu cầu PMF có thể không kết nối được với router. "
                "Tác động chính là gián đoạn truy cập, trong khi dữ liệu vẫn có lớp mã hóa."),
    "wpa2_no_pmf": ("Yêu cầu ngắt kết nối giả mạo có thể làm gián đoạn Wi-Fi. "
                    "Mã hóa vẫn bảo vệ nội dung truyền đi, nên nguy cơ chính là mất kết nối tạm thời."),
}


def _rule_risk_reason(reference, evidence, report, quality):
    """Explain a direct rule match on partial evidence without guessing missing settings."""
    rules = {reason.partition(" · ")[0] for reason in reference.reasons}
    if rules & {"WIFI-PROT-002", "WIFI-ENC-001"}:
        if reference.level == "HIGH":
            if "WIFI-ENC-001" in rules:
                return "Bộ mã cũ có thể làm lộ dữ liệu. Lần quét chưa xác nhận được lựa chọn mã hóa hiện đại thay thế."
            return "Thiết bị có thể buộc phải dùng WPA1 vì lần quét chưa ghi nhận chế độ nào mạnh hơn."
        if "WIFI-ENC-001" in rules and any(
                selectors(v["features"], ("group_cipher",)) & LEGACY for v in evidence["advertised_security"]):
            return RISK_REASONS["legacy_group"]
        return RISK_REASONS["legacy_option"]
    if "WIFI-PMF-002" in rules:
        return RISK_REASONS["wpa2_no_pmf"]
    if "WIFI-PMF-001" in rules:
        return RISK_REASONS["pmf_gap"]
    return risk_explanation(report, evidence, reference, quality)


def conclusion(report, ledger, evidence, status, reference, quality):
    """Return the risk already selected by the report or the current project rules."""
    unrated = "Chưa xếp mức rủi ro"
    if not evidence.get("advertised_security"):
        return unrated, ("Cần bản tin của router để biết các chế độ bảo mật mà thiết bị có thể chọn. "
                         "Hãy quét lại đúng điểm truy cập để thu thông tin này.")
    if not report:
        if "Lỗi" in status:
            return unrated, "Phân tích AI gặp lỗi. Hãy chạy lại phân tích trên hồ sơ đã lưu."
        if ledger["configuration"] == "UNKNOWN":
            return unrated, "Chưa có kết luận của AI. Hãy kiểm tra các thông số còn thiếu trong thẻ Tiêu chí."
        return unrated, "Chưa có kết luận của AI. Mức bảo vệ ở trên chỉ phản ánh cấu hình mà router công bố."
    level = reference.level if reference else report["overall_risk"]
    if level == ABSTAIN:
        return unrated, risk_explanation(report, evidence, quality=quality, summary=True)
    title = "Rủi ro liên kết " + vi(level).lower()
    if reference and not reference.scenario:
        return title, _rule_risk_reason(reference, evidence, report, quality)
    scenario = reference.scenario if reference else report["decision"]["scenario"]
    why = RISK_REASONS[scenario]
    mode = single_value(ledger["criteria"], "Protocol")
    if scenario == "legacy_option" and "WPA1" in mode and "WPA2" in mode:
        why = ("Thiết bị vẫn có thể dùng WPA2. Rủi ro tăng khi thiết bị chọn WPA1, "
               "nhưng lần quét này chưa xác nhận có thiết bị nào đang dùng chuẩn cũ.")
    elif scenario == "protected_link" and any(
            r["criterion"] == CRITERION and r["status"] == "NEEDS_IMPROVEMENT" for r in ledger["criteria"]):
        why = "Mã hóa hiện đại hạn chế nguy cơ lộ dữ liệu nếu khóa đủ mạnh. Điểm yếu của mật khẩu được đánh giá riêng."
    return title, why


def short_review(report, ledger, evidence, status, *, reference=None, quality=None):
    parts = [("Tiêu chí đánh giá", "heading"), *summary_criteria(ledger, evidence)]
    check = next((row for row in ledger["criteria"] if row["criterion"] == CRITERION), None)
    if check:
        passed = check["status"] == "GOOD"
        message = vi(check["observation"])
        if passed:
            message = "Đạt kiểm tra cơ bản. " + message
        else:
            message += " Hãy đổi sang mật khẩu dài, riêng cho mạng này."
        parts.extend([("Mật khẩu Wi-Fi", "heading"), (message, "body" if passed else "review")])
    elif has_unrecorded_passphrase(ledger, evidence):
        parts.extend([("Mật khẩu Wi-Fi", "heading"), ("Chưa đánh giá.", "muted")])
    if not evidence.get("advertised_security"):
        parts.extend(usb_summary(evidence))
    if not report and evidence.get("conflicting_evidence"):
        parts.append(("Các bản tin mâu thuẫn. Hãy quét lại đúng điểm truy cập.", "review"))

    heading = "Kết luận  ·  Theo tiêu chí của LukaSec" if reference else "Kết luận"
    parts.append((heading, "heading"))
    if evidence.get("advertised_security") and ledger["configuration"] != "UNKNOWN":
        parts.extend([(f"Mức bảo vệ Wi-Fi · {vi(ledger['configuration'])}.", "verdict"),
                      (protection_reason(ledger, evidence), "body")])
    title, why = conclusion(report, ledger, evidence, status, reference, quality)
    parts.extend([(title + ".", "verdict"), (why, "body")])
    if not evidence.get("conflicting_evidence") and (not report or reference or report["overall_risk"] != ABSTAIN):
        gaps = observed_gaps(ledger, evidence)
        if gaps:
            parts.append(("Khuyến nghị  ·  " + gaps[0], "advice"))
        elif ledger["configuration"] in ("GOOD", "EXCELLENT"):
            mode = single_value(ledger["criteria"], "Protocol")
            if mode == "WPA2/WPA3 Transition":
                tip = "Chỉ tắt chế độ chuyển tiếp sau khi xác nhận mọi thiết bị đều hỗ trợ WPA3."
            elif ledger["configuration"] == "EXCELLENT":
                tip = "Duy trì WPA3-Personal và dùng mật khẩu riêng cho mạng này. Sau khi đổi cấu hình, hãy quét lại để kiểm tra."
            else:
                tip = "Giữ mã hóa hiện tại. Nếu router và tất cả thiết bị đều hỗ trợ WPA3, hãy cân nhắc chuyển sang WPA3."
            if not check or check["status"] == "GOOD":
                parts.append(("Khuyến nghị  ·  " + tip, "advice"))
    return parts


def compact_document(parent, view_type=DocumentView):
    view = view_type(parent)
    view.text.configure(width=1, height=1, padx=20, pady=12, spacing1=2, spacing2=3, font=(FONT, 11))
    view.text.tag_configure("heading", font=(FONT, 12, "bold"), spacing1=9, spacing3=8, foreground=INK)
    view.text.tag_configure("muted", font=(FONT, 10), spacing1=8)
    view.text.tag_configure("review", spacing3=6)
    bar = next(child for child in view.winfo_children() if isinstance(child, ttk.Scrollbar))
    bar.pack_forget()
    view.text.pack_forget()
    view.text.grid(row=0, column=0, sticky="nsew")
    bar.grid(row=0, column=1, sticky="ns")
    view.columnconfigure(0, weight=1)
    view.rowconfigure(0, weight=1)
    def scroll(first, last):
        bar.set(first, last)
        if float(first) <= 0 and float(last) >= 1:
            bar.grid_remove()
        else:
            bar.grid()
    view.text.configure(yscrollcommand=scroll)
    return view


class ConclusionView(DocumentView):
    """Keep the report selectable while styling its labels separately from the prose."""

    def resize(self, tier, *, compact=False):
        text = self.text
        text.configure(padx=22 + 4 * tier, pady=15 + 3 * tier, font=(FONT, 11 + tier),
                       foreground="#273F58", spacing1=1, spacing2=4 + tier, spacing3=3,
                       highlightthickness=0)
        text.tag_configure("heading", font=(FONT, 14 + tier, "bold"), foreground=INK,
                           spacing1=14 + tier * 2, spacing3=10 + tier)
        text.tag_configure("first", spacing1=2)
        text.tag_configure("body", spacing1=5 + tier, spacing3=9 + tier)
        text.tag_configure("muted", font=(FONT, 10 + tier), foreground="#506B87")
        text.tag_configure("check", tabs=(136 + tier * 12,), lmargin2=136 + tier * 12,
                           spacing1=3, spacing3=6 + tier)
        for tag, color in (("criterion", "#12674F"), ("risk", "#AE3540"), ("review", "#91530C"),
                           ("unknown", "#546D86"), ("info", "#235997")):
            text.tag_configure(tag, foreground=color, font=(FONT, 10 + tier, "bold"))
        text.tag_configure("verdict", foreground=INK, font=(FONT, 12 + tier, "bold"),
                           tabs=(174 + 15 * tier,), spacing1=5 + tier, spacing3=3 + tier)
        text.tag_configure("level", font=(FONT, 11 + tier, "bold"))
        text.tag_configure("advice", foreground="#155495", spacing1=6, spacing3=5)
        text.tag_configure("source", foreground="#59718C", font=(FONT, 10 + tier))
        if compact:
            # Keep both explanations in view on short displays with a password check.
            text.configure(pady=9, spacing2=2)
            text.tag_configure("heading", font=(FONT, 13, "bold"), spacing1=7, spacing3=5)
            text.tag_configure("check", spacing1=1, spacing3=4)
            text.tag_configure("body", spacing1=2, spacing3=4)
            text.tag_configure("verdict", spacing1=3, spacing3=1)
        for tag, foreground, background in (
                ("good", "#086448", "#E2F6EE"), ("warn", "#8C4B00", "#FFF0D6"),
                ("poor", "#A02636", "#FCE7EA"), ("pending", "#425D77", "#EAF0F6")):
            text.tag_configure(tag, foreground=foreground, background=background)

    def show(self, parts, configuration, risk):
        text = self.text
        text.configure(state="normal")
        text.delete("1.0", "end")
        colors = {"EXCELLENT": "good", "GOOD": "good", "LOW": "good",
                  "NEEDS_IMPROVEMENT": "warn", "MEDIUM": "warn", "POOR": "poor", "HIGH": "poor"}
        for index, (line, tag) in enumerate(parts):
            label, separator, detail = line.partition("  ·  ")
            if tag == "heading":
                text.insert("end", label, ("heading", "first") if not index else "heading")
                if separator:
                    text.insert("end", "   " + detail, "source")
            elif tag == "verdict":
                protection = line.startswith("Mức bảo vệ")
                level = configuration if protection else risk
                if level in colors:
                    title = "Mức bảo vệ Wi-Fi" if protection else "Rủi ro liên kết"
                    text.insert("end", title + "\t", "verdict")
                    text.insert("end", "  " + vi(level) + "  ", ("level", colors[level]))
                else:
                    text.insert("end", line.removesuffix("."), ("verdict", "pending"))
            elif separator and tag in ("criterion", "review", "risk"):
                if label == "Chưa xác minh":
                    tag = "unknown"
                elif label == "PMF của router":
                    tag = "info"
                text.insert("end", label, ("check", tag))
                text.insert("end", "\t" + detail, "check")
            else:
                text.insert("end", line, tag)
            if index < len(parts) - 1:
                text.insert("end", "\n")
        text.configure(state="disabled")
        text.yview_moveto(0)


class Facts(ttk.Frame):
    """Keep router observations and the recommended action visible beside the review."""
    def __init__(self, parent):
        super().__init__(parent)
        self.view = compact_document(self)
        self.view.pack(fill="both", expand=True)
        self.resize(0)

    def resize(self, tier):
        text = self.view.text
        text.configure(background="#EFF6FF", highlightthickness=0, padx=21 + tier * 4, pady=15 + tier * 3,
                       font=(FONT, 11 + tier), foreground="#263F5B", spacing2=4 + tier)
        text.tag_configure("heading", foreground="#154E92", font=(FONT, 13 + tier, "bold"),
                           spacing1=2, spacing3=9 + tier)
        text.tag_configure("key", foreground="#4D6988", font=(FONT, 10 + tier), spacing1=7 + 2 * tier, spacing3=1)
        text.tag_configure("value", foreground=INK, font=(FONT, 11 + tier, "bold"), spacing3=7 + tier)
        text.tag_configure("action_title", foreground="#154E92", font=(FONT, 13 + tier, "bold"),
                           spacing1=17 + 2 * tier, spacing3=7)
        text.tag_configure("action", spacing2=4 + tier, spacing3=0)

    def show_link(self, advertised, advice=""):
        parts = [("Router quảng bá", "heading")]
        for name, value in advertised:
            parts.extend([(name, "key"), (value, "value")])
        if advice:
            parts.extend([("Khuyến nghị", "action_title"), (advice, "action")])
        self.view.set(parts)
