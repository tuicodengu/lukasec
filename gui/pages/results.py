"""Present a completed Assessment or a selected archived Assessment."""
import json
from gui.vietnamese import SCENARIOS, label as vi, observation, localized_scenario, knowledge_parts, risk_label
import tkinter as tk
from ai_core.analyzer import local_qwen_enabled
from gui.design import TEAL, FONT, INK, align_heading, page_layout
from tkinter import ttk

from application.wifi_evidence.library import assessment_mode
from gui.components import Page
from gui.pages.result_design import Metric, NetworkStrip, action, configure_report_styles, report_dialog
from gui.pages.assessment_tables import STATES, CriteriaTable, criterion_rows
from gui.pages.network_charts import NetworkFigures
from gui.pages.assessment_summary import (ConclusionView, Facts, compact_document, has_unrecorded_passphrase, key_facts, link_summary,
                                          risk_explanation, short_review, usb_pmf, verified_usb_link)
from processing.methodology import POLICY
from processing.scoped_assessment import ABSTAIN


def display_value(value):
    if isinstance(value, list) and all(isinstance(item, dict) and "name" in item for item in value):
        return ", ".join(item["name"] for item in value)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return ", ".join(value)
    return vi(value) if isinstance(value, (bool, str)) else json.dumps(value, ensure_ascii=False)


COLORS = {"EXCELLENT":"#14643D", "GOOD":TEAL, "FAIR":"#285CA3",
          "LOW":TEAL, "SUFFICIENT":TEAL, "POOR":"#B63742", "HIGH":"#B63742",
          "MEDIUM":"#9C5500", "NEEDS_IMPROVEMENT":"#9C5500", "PARTIAL":"#9C5500"}


def citations(row):
    refs = row["evidence_refs"] + row["knowledge_refs"]
    return "  ·  ".join(refs) or "Chưa có quan sát trực tiếp"


def technical_basis(ledger, evidence):
    rows = [("Các cơ chế quan sát được", "heading")]
    if evidence.get("advertised_security"):
        rows.append((link_summary(ledger, evidence), "body"))
    grouped = {}
    for row in ledger["criteria"]:
        if row["criterion"] == "Connected security":
            continue
        key = row["criterion"], row["status"], row["observation"], tuple(row["knowledge_refs"])
        entry = grouped.setdefault(key, dict(row, evidence_refs=[]))
        entry["evidence_refs"].extend(ref for ref in row["evidence_refs"] if ref not in entry["evidence_refs"])
    for entry in grouped.values():
        state = entry["status"]
        tag = {"POOR":"risk","NEEDS_IMPROVEMENT":"review","GOOD":"positive"}.get(state,"muted")
        label = "PMF của router" if entry["criterion"] == "PMF" else vi(entry["criterion"])
        title = label + "   ·   " + STATES[state][0]
        rows.extend([(title, tag),
                     (observation(entry["observation"]), "body"), (citations(entry),"muted")])
    return rows


def input_sections(result):
    """Reconstruct the bounded model task, separate from the larger saved ai_input.json."""
    compact = result["compact"]
    report = result["report"]
    sections = {}
    if compact.get("advertised_security"):
        def projected_input():
            from ai_core.decision import task
            try:
                request, _ = task(compact, result["knowledge"],
                                  methodology_version=report["methodology_version"] if report else POLICY)
            except (KeyError, TypeError, ValueError):
                return [("Thiếu dữ liệu để dựng lại đầu vào của mô hình.", "review")]
            return [("Dữ liệu dùng để phân tích", "heading"),
                    (f'{len(request["evidence"])} mục quan sát   ·   {len(request["knowledge"])} mục kiến thức   ·   '
                     f'{len(request["scenarios"])} tình huống để AI cân nhắc', "body"),
                    ("Đầu vào được dựng lại từ hồ sơ đã lưu. Tên Wi-Fi, BSSID và mật khẩu không nằm trong phần này.", "muted"),
                    ("Vai trò của AI", "heading"),
                    ("AI đối chiếu bằng chứng với các tình huống được phép, chọn nhận định và ưu tiên một khuyến nghị. "
                     "Nếu chưa đủ căn cứ, AI có thể chưa xếp mức rủi ro.", "body"),
                    ("Nội dung đầu vào", "heading"),
                    (json.dumps(request, ensure_ascii=False, indent=2), "code")]
        sections["Đầu vào"] = projected_input
    if report:
        mode = "Chọn câu đã kiểm chứng" if report["synthesis_mode"] == "extractive" else "Tự viết nhận xét"
        sections["Phản hồi AI"] = [
            (report["model"], "heading"),
            (mode + "   ·   " + vi(report["decision"]["emphasis"]), "muted"),
            (localized_scenario(report)[0], "body"),
            ("Quyết định của mô hình", "heading"),
            (json.dumps(report["decision"], ensure_ascii=False, indent=2), "code")]
    return sections


class ResultsPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, None)
        configure_report_styles(self)
        self.status_label.pack_forget()
        self.bar.pack_configure(padx=12, pady=(9, 12))
        self.heading = ttk.Label(self.bar, text="Kết quả phân tích", style="Title.TLabel")
        self.heading.pack(side="left", anchor="nw")
        self.ai_button = action(self.bar, "Đầu vào AI", self.view_input, primary=True)
        self.basis_button = action(self.bar, "Căn cứ đánh giá", self.show_details)
        self.retry = self.button("Chạy Qwen", self.retry_local)
        self.retry.configure(style="Accent.TButton", width=0)
        self.retry.pack_forget()
        self.status_area = NetworkStrip(self, self.status_label)
        self.status_area.pack(fill="x", padx=12, pady=(0, 10))
        self.status_label.lift()
        self.network = self.status_area.name
        self.metrics = ttk.Frame(self, style="Metric.TFrame", padding=(3, 13))
        self.metrics.pack(side="bottom", fill="x", padx=12, pady=(0, 10))
        self.cards = []
        for index, title in enumerate(("Mức bảo vệ Wi-Fi", "Mức rủi ro", "Dữ liệu đánh giá")):
            column = index * 2
            if column:
                tk.Frame(self.metrics, bg="#D9E6F4", width=1).grid(row=0, column=column - 1, sticky="ns", pady=3)
            self.metrics.columnconfigure(column, weight=1, uniform="metric")
            cell = Metric(self.metrics, title)
            cell.grid(row=0, column=column, sticky="nsew", padx=13)
            self.cards.append(cell)
        self.values = [card.value for card in self.cards]
        self.tabs = ttk.Notebook(self, style="Results.TNotebook")
        self.tabs.pack(fill="both", expand=True, padx=12, pady=(0,10))
        self.views = {"ai": compact_document(self.tabs, ConclusionView), "criteria": CriteriaTable(self.tabs),
                      "figures": NetworkFigures(self.tabs)}
        self.tabs.add(self.views["criteria"], text="Tiêu chí")
        self.tabs.add(self.views["ai"], text="Kết luận")
        self.views["ai"].resize(0)
        self.facts = Facts(self.views["ai"])
        self.facts.grid(row=0, column=2, sticky="nsew", padx=(1, 0))
        self.views["ai"].columnconfigure(0, weight=2, uniform="content")
        self.views["ai"].columnconfigure(2, weight=1, uniform="content")
        self.tabs.add(self.views["figures"], text="Số liệu mạng")
        self.folder = None
        self._size_tier = None
        self.tabs.bind("<<NotebookTabChanged>>", self._fit_content, add="+")
        self.bind("<Configure>", self._resize_report, add="+")
        self.refresh()

    def _fit_content(self, event=None):
        # Bound the reading area on tall desktop displays without hiding text on laptops.
        selection = self.tabs.select()
        tier = self._size_tier[0] if self._size_tier else 0
        if selection == str(self.views["figures"]):
            self.tabs.pack_configure(fill="both", expand=True)
        else:
            height = 550 + 58 * tier
            self.tabs.configure(height=height)
            self.tabs.pack_configure(fill="both", expand=False)

    def _resize_report(self, event):
        if event.widget is not self:
            return
        tier, pad = page_layout(event.width, event.height)
        compact = event.height < 720
        if (tier, pad, compact) == self._size_tier:
            return
        self._size_tier = (tier, pad, compact)
        align_heading(self, tier, pad)
        self._fit_content()
        self.status_area.configure(padding=(16 + 2 * tier, 8 + tier * 2))
        self.status_area.pack_configure(pady=(0, 10 + tier * 2))
        self.status_area.name.configure(font=(FONT, 13 + tier, "bold"))
        self.status_label.configure(font=(FONT, 10 + tier))
        self.metrics.pack_configure(pady=(0, 10 + tier * 2))
        self.metrics.configure(padding=(3, 12 + tier * 2))
        for card in self.cards:
            card.grid_configure(padx=13 + 2 * tier)
            card.resize(tier)
        style = ttk.Style(self)
        for name in ("Basis.TButton", "Model.TButton"):
            style.configure(name, font=(FONT, 10 + tier, "bold"), padding=(13 + 2 * tier, 8 + tier))
        inset = (20 + tier * 3, 8 + tier * 2)
        style.configure("Results.TNotebook.Tab", font=(FONT, 10 + tier, "bold"), padding=inset)
        style.map("Results.TNotebook.Tab", padding=[("selected", inset)])
        self.views["ai"].resize(tier, compact=compact)
        self.facts.resize(tier)

    def refresh(self):
        selected = self.app.latest_assessment
        if not selected:
            records, _ = self.app.assessment_library.records()
            if records:
                selected = self.app.latest_assessment = {"folder":records[0].folder}
        self.folder = selected["folder"] if selected else None
        self.retry.pack_forget()
        self.cards[0].caption.configure(text="Mức bảo vệ Wi-Fi")
        self.cards[1].caption.configure(text="Mức rủi ro")
        self.cards[2].caption.configure(text="Dữ liệu đánh giá")
        for card in self.cards:
            card.display()
        for view in self.views.values():
            view.set([])
        self.details = {}
        self.ai_sections = {}
        self.basis_button.state(["disabled"])
        self.ai_button.state(["disabled"])
        self.network.configure(text="Chưa chọn mạng")
        self.facts.grid_remove()
        self.facts.view.set([])
        self.views["ai"].columnconfigure(2, weight=0, uniform="")
        self.tabs.select(self.views["ai"])
        for tab in ("criteria", "figures"):
            self.tabs.tab(self.views[tab], state="disabled")
        if not self.folder:
            self.views["ai"].set([("Chưa có phiên đánh giá", "heading"), ("Vào Quét Wi-Fi để bắt đầu đánh giá hoặc mở Lịch sử để xem lại một phiên đã lưu.", "body")])
            self.status.set("")
            return

        try:
            result = self.app.assessment_library.assessment(self.folder)
        except (OSError, ValueError, KeyError, TypeError):
            self.status.set("Không đọc được hồ sơ này.")
            self.views["ai"].set([("Không đọc được hồ sơ. Hãy chọn lại trong Lịch sử.", "review")])
            return
        partial = not result["compact"].get("advertised_security")
        self.basis_button.state(["!disabled"])
        for tab in ("criteria", "figures"):
            self.tabs.tab(self.views[tab], state="normal")
        self.tabs.select(self.views["criteria"])
        target = result["full"]["target_network"]
        compact = result["compact"]
        diagnostics = (result["full"].get("extensions", {}).get("connected_assessment", {})
                       .get("local", {}).get("link_diagnostics", {}))
        session = verified_usb_link(compact)
        if session:
            self.cards[2].caption.configure(text="Dữ liệu quảng bá")
        frames = compact["observations"]["frame_statistics"]["total_frames"]
        quality = result["quality"]
        title = target["ssid"].get("value") or ("Mạng ẩn" if target["ssid"].get("status") == "hidden" else "Chưa rõ tên Wi-Fi")
        summary = [
            ("Thông tin phiên", "heading"),
            ("Chế độ · " + vi(assessment_mode(result["manifest"], compact)), "body"),
            ("Chưa thu được bản tin quảng bá." if partial else
             f"Kênh {target.get('channel') or '—'} · Đã thu {frames} khung tin · {vi(quality.get('status', 'Unknown'))}", "heading"),
            (f"Nguồn · {vi(result['manifest'].get('capture_source', 'Unknown'))}", "muted"),
        ]
        if partial and (failure := result["manifest"].get("passive_failure")):
            summary.insert(3, (failure["reason"], "review"))
        evidence = []
        for variant in compact["advertised_security"]:
            evidence.append((f"{variant['evidence_id']} · {variant['observation_count']} bản tin quảng bá", "heading"))
            evidence.extend((f"{vi(field)} · {display_value(feature['value'])}", "body")
                            for field, feature in variant["features"].items() if feature["status"] == "known")
        evidence.append(("Thông tin còn thiếu khi thu thụ động", "heading"))
        evidence.extend((vi(item), "review") for item in quality.get("missing", []))
        evidence.extend((vi(item["reason"]) + " · " + ", ".join(vi(f) for f in item["fields"]), "body")
                        for item in compact.get("missing_information", []))
        if compact.get("conflicting_evidence"):
            evidence.append(("Bằng chứng mâu thuẫn", "heading"))
            evidence.extend((vi(item["field"]) + " · " + ", ".join(item["variant_refs"]), "review")
                            for item in compact["conflicting_evidence"])
        if management := compact["observations"].get("advanced_passive"):
            evidence.append(("Sự kiện quản lý đã ghi nhận", "heading"))
            counts = management["event_counts"]
            evidence.extend((vi(role) + f" · {count}", "body")
                            for role, count in counts.items())
            if not counts:
                evidence.append(("Chưa ghi nhận sự kiện kết nối trong thời gian thu dữ liệu.", "muted"))
            evidence.append(("Bản tin thụ động chưa xác nhận cơ chế bảo mật của từng phiên kết nối.", "muted"))
            for event in compact["observations"]["connection_events"]:
                evidence.append((vi(event["role"]) + " · "
                                 + ", ".join(event["evidence_refs"]), "muted"))
                evidence.extend((vi(field) + " · " + display_value(value["value"]), "body")
                                for field, value in event["features"].items() if value["status"] == "known")
            if management["advertisement_inconsistencies"]:
                evidence.append(("Yêu cầu kết nối khác với thông tin quảng bá đã thu.", "review"))
        if connected := compact.get("connected"):
            outcome = vi(connected["outcome"])
            evidence.append((f'Phiên kết nối · {vi(connected["status"])} ({outcome})', "heading"))
            if link := connected["connected_security"]:
                evidence.append(("Đã xác minh BSSID trên thiết bị USB · connected-link", "body"))
                for field in ("protocol", "stability"):
                    value = link[field]
                    evidence.append((f'{vi(field)} · '
                                     f'{display_value(value) if value is not None else "Chưa rõ"}', "body"))
                if session:
                    evidence.append((f"PMF của phiên USB · {usb_pmf(session)}", "body"))
                source = {"driver": "trình điều khiển Wi-Fi (iw)", "supplicant": "wpa_supplicant",
                          "both": "trình điều khiển Wi-Fi và wpa_supplicant",
                          "conflict": "thông tin trên máy không nhất quán",
                          "unavailable": "máy chưa cung cấp đủ thông tin"}.get(diagnostics.get("pmf_source"))
                if source:
                    evidence.append(("Nguồn kiểm tra PMF · " + source, "muted"))
                evidence.append(("Mật khẩu Wi-Fi dùng để kết nối USB. LukaSec không đăng nhập trang quản trị router.", "muted"))
            else:
                evidence.append(("Có dữ liệu thụ động. Chưa xác minh bảo mật của phiên kết nối.", "review"))
                self.status.set(f'Đã thu dữ liệu thụ động. Kết nối chưa hoàn tất ({outcome}). Đầu vào AI đã sẵn sàng.')
            if network := connected["network_configuration"]:
                evidence.append(("Cấu hình mạng của thiết bị USB · connected-network", "heading"))
                for family in ("ipv4", "ipv6"):
                    config = network[family]
                    evidence.append((f'{family.upper()} · độ dài tiền tố {config["prefix_lengths"] or "chưa rõ"} · '
                                     f'DHCP {vi(config["dhcp"])} · DNS {config["dns_count"] or "chưa rõ"} · '
                                     f'cổng mặc định {vi(config["gateway"])} · số tuyến {config["route_count"]}', "body"))
                evidence.append((f'Trang đăng nhập mạng · {vi(network["captive_portal"])}', "body"))
                if connected["status"] == "incomplete" and not partial:
                    self.status.set(f'Kết nối chưa hoàn tất ({outcome}). Đầu vào AI đã sẵn sàng.')
            checks = connected["verification"]
            evidence.append(("Kết quả kiểm tra các địa chỉ được phép", "heading"))
            evidence.extend((f'{vi(check["kind"])} · {vi(check["observed"])} · '
                             f'{check["evidence_id"]}', "body") for check in checks)
            if not checks:
                evidence.append(("Chưa có kết quả kiểm tra địa chỉ đích.", "muted"))
            elif any(check["kind"] == "management_exposure" for check in checks):
                evidence.append(("Kiểm tra cổng TCP chỉ cho biết máy có thể kết nối đến cổng đó hay không. "
                                 "LukaSec không thử đăng nhập router.", "muted"))

        report = result["report"]
        # Render configuration using today's rules while preserving the validated AI decision.
        ledger = result["ledger"]
        if any(r["criterion"] == "Wi-Fi passphrase" for r in ledger["criteria"]) or has_unrecorded_passphrase(ledger, compact):
            self.cards[0].caption.configure(text="Cấu hình liên kết")
            self.cards[1].caption.configure(text="Rủi ro liên kết")
        archived = result["archived_output"]
        failure = selected.get("ai_status", "") if selected.get("ai_status", "").startswith("AI analysis failed") else result["ai_status"]
        has_ads = bool(compact.get("advertised_security"))
        status = "Đã phân tích bằng " + report["model"] if report else "Chưa chạy AI"
        if not report:
            if not has_ads:
                status = "Chưa có bản tin quảng bá để AI phân tích"
            elif "failed" in failure.lower() or "invalid" in failure.lower():
                status = "Lỗi phân tích AI · Chưa xếp mức rủi ro"
            elif archived:
                status = "Kết quả cũ · Chọn Chạy Qwen để đánh giá lại"
            elif not local_qwen_enabled():
                status = "Chưa có kết quả AI · Kiểm tra Cài đặt"
            if has_ads and local_qwen_enabled():
                self.retry.pack(side="right",padx=3,pady=3)
                self.retry.state(["!disabled"])
        if getattr(self.app, "presentation", False):
            title = "Wi-Fi đã ẩn tên"
        self.network.configure(text=title[:48] + ("…" if len(title) > 48 else ""))
        reference = result["risk_reference"]
        risk = report["overall_risk"] if report else "NOT_ASSESSED"
        if reference:
            status = "Rủi ro theo tiêu chí LukaSec"
            risk = reference.level
        elif risk == ABSTAIN:
            status = "Xem lý do trong phần Kết luận"
        self.status.set(status)
        risk_text = risk_label(risk)
        self.cards[1].display(risk_text, COLORS.get(risk, "#536D84"))
        for card, value in ((self.cards[0], ledger["configuration"]), (self.cards[2], ledger["coverage"])):
            card.display(vi(value), COLORS.get(value, "#536D84"))
        parts = short_review(report, ledger, compact, status, reference=reference, quality=quality)
        # Missing and conflicting fields are already listed on the left.
        facts = [(name, value) for name, value in key_facts(ledger, compact)
                 if value.casefold() not in {"chưa xác định", "chưa rõ", "có khác biệt"}]
        if facts:
            advice = parts.pop()[0].removeprefix("Khuyến nghị  ·  ") if parts[-1][1] == "advice" else ""
            self.views["ai"].columnconfigure(2, weight=1, uniform="content")
            self.facts.grid()
            self.facts.show_link(facts, advice)
        self.views["ai"].show(parts, ledger["configuration"], risk)
        criteria = technical_basis(ledger, compact)
        if report:
            expanded = [("Mức rủi ro  ·  " + risk_text, "heading")]
            if reference and report["overall_risk"] == ABSTAIN:
                expanded.append(("LukaSec xếp mức theo quy tắc của dự án. AI chưa đưa ra kết luận.", "muted"))
            elif reference:
                expanded.append((f"LukaSec đã đối chiếu lại cùng bản tin theo tiêu chí {POLICY}. Báo cáo gốc vẫn được lưu.", "muted"))
            if reference and reference.reasons:
                expanded.extend((reason, "body") for reason in reference.reasons)
            elif risk == ABSTAIN:
                expanded.append((risk_explanation(report, compact, quality=quality), "body"))
            else:
                explanation, *details = SCENARIOS[reference.scenario] if reference else localized_scenario(report)
                expanded.append((explanation, "body"))
                for name, detail in zip(("Điều kiện", "Khả năng xảy ra", "Tác động"), details):
                    expanded.append((name + "   ·   " + detail, "body"))
            if reference and reference.scenario == "wpa2_no_pmf":
                expanded.extend((citations(row), "muted") for row in ledger["criteria"]
                                if row["criterion"] == "PMF" and row["status"] == "NEEDS_IMPROVEMENT")
            else:
                expanded.append((citations(report["scenario"]), "muted"))
            if "credential_action" in report["decision"]:
                expanded.extend([("Mật khẩu Wi-Fi · Khuyến nghị của AI", "heading"),
                                 (vi(report["decision"]["credential_action"]), "body"),
                                 ("connected-link  ·  wifi.passphrase_policy", "muted")])
            recommendations = [text for text in report["recommendations"] if text in ledger["recommendations"]]
            if recommendations:
                expanded.append(("Khuyến nghị về liên kết" if "credential_action" in report["decision"] else "Khuyến nghị", "heading"))
                expanded.extend(("•  " + vi(text), "body") for text in recommendations)
            if report["methodology_version"] != POLICY and not reference:
                expanded.append((f"Cấu hình được đối chiếu theo tiêu chí {POLICY}. Mức rủi ro của AI giữ nguyên theo báo cáo đã lưu.", "muted"))
            criteria.extend([("Kết luận theo các tiêu chí", "heading"), *expanded])
        elif "failed" in failure.lower() or "invalid" in failure.lower():
            criteria.insert(0, (vi(failure)[:260], "review"))
        criteria.append(("Phạm vi và giới hạn", "heading"))
        criteria.append(("Mức độ đầy đủ khi xét toàn mạng · " + vi(ledger["broader_coverage"]), "body"))
        criteria.append(("Chưa xác minh · " + " · ".join(vi(v) for v in ledger["unknown_information"]), "body"))
        criteria.extend((vi(line), "muted") for line in ledger["limitations"])
        self.views["criteria"].set(criterion_rows(ledger, compact))
        self.views["figures"].set(compact)
        if compact.get("limitations"):
            evidence.append(("Giới hạn thu thập", "heading"))
            evidence.extend((vi(line), "muted") for line in compact["limitations"])
        self.details = {"Căn cứ đánh giá": criteria,
                        "Dữ liệu Wi-Fi": summary + evidence,
                        "Nguồn tham khảo": knowledge_parts(result["knowledge"])}
        self.ai_sections = input_sections(result)
        if self.ai_sections:
            self.ai_button.state(["!disabled"])

    def show_details(self):
        if self.details and self.editable():
            report_dialog(self, "Căn cứ đánh giá", self.details)

    def view_input(self):
        if self.ai_sections and self.editable():
            report_dialog(self, "Dữ liệu của mô hình", self.ai_sections)

    def retry_local(self):
        if not self.folder or not self.editable():
            return
        if not local_qwen_enabled():
            self.status.set("Hãy bật Qwen trong Cài đặt.")
            return
        folder=self.folder
        def done(record):
            self.app.latest_assessment=record
            if not self.app.closing:
                self.app.show_page("Assessment Results")
        self.run(lambda:self.app.assessment_library.replay(folder,cancel=self.worker.cancel,report=self.worker.report),
                 done,stage="Đang mở dữ liệu đã lưu…")
