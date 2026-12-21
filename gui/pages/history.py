"""Assessment/history/report actions operate on explicit selected saved records."""
from __future__ import annotations
import json
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from application.wifi_evidence.library import export_assessment
from gui.folders import open_folder
from gui.vietnamese import label as vi, risk_label
from processing.advertisement_review import ORDER
from secure_wave.application.presentation import comparison, local_time, field_label, value_text
from core.edition_reports import export_report
from secure_wave.domain.models import AccessPoint
from gui.pages.assessment import overview_parts
from gui.pages.scanner import network_details
from ai_core.analyzer import local_qwen_enabled
from gui.components import tree, DocumentView, detail_dialog, text_dialog
from gui.design import FONT, INK
from gui.pages.workspace_design import WHITE, WorkspacePage, button, empty_message, history_table, line


def _timestamp(value):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone().strftime("%d/%m/%Y %H:%M:%S")
    except (ValueError, AttributeError):
        return str(value or "Chưa rõ")


HISTORY_FILTERS = {
    "Cần xem lại": lambda row: row.headline == "Needs review",
    "Chưa đánh giá": lambda row: row.headline == "Not assessed",
    "Chưa xếp mức": lambda row: row.headline == "Insufficient Evidence" and not row.reference,
    "Theo tiêu chí LukaSec": lambda row: bool(row.reference),
    "Đã xếp mức": lambda row: row.displayed_risk in ORDER,
    "Đủ dữ liệu": lambda row: row.quality == "EVIDENCE_READY",
    "Dữ liệu một phần": lambda row: row.quality == "PARTIAL_EVIDENCE",
    "Không có dữ liệu": lambda row: row.quality == "NO_EVIDENCE",
    "Chưa rõ chất lượng": lambda row: row.quality == "Unknown",
}


class ComparisonDialog(tk.Toplevel):
    def __init__(self,parent,before,after):
        data=comparison(before,after)
        super().__init__(parent);self.title("So sánh hai phiên");self.geometry("1040x650");self.minsize(720,440)
        ttk.Label(self,text=f"Trước · {local_time(before['result']['assessed_at'])} — {data['previous']}\nSau · {local_time(after['result']['assessed_at'])} — {data['current']}",wraplength=980,style="Section.TLabel").pack(anchor="w",padx=14,pady=12)
        ttk.Label(self,text=data["limitation"],wraplength=980,style="Hint.TLabel").pack(anchor="w",padx=14,pady=5)
        category=tk.StringVar(value="Tất cả thay đổi")
        choices=["All Changes","Newly Detected Risks","Resolved Risks","Configuration Changes","Scope Change","Additional Information","Missing Information","Unchanged Findings"]
        translations = dict(zip(choices, ("Tất cả thay đổi","Rủi ro mới","Rủi ro đã xử lý","Cấu hình thay đổi","Phạm vi thay đổi","Thông tin bổ sung","Thông tin còn thiếu","Không thay đổi")))
        combo=ttk.Combobox(self,textvariable=category,values=list(translations.values()),state="readonly",width=34);combo.pack(anchor="w",padx=14,pady=6)
        table=tree(self,["Tiêu chí","Trước","Sau","Thay đổi"],[300,150,150,260])
        def render(event=None):
            table.delete(*table.get_children())
            for i,row in enumerate(data["rows"]):
                if combo.current() > 0 and not row["change"].startswith(choices[combo.current()]):continue
                table.insert("","end",iid=str(i),values=(row["check"],row["previous"],row["current"],translations.get(row["change"],row["change"])))
        combo.bind("<<ComboboxSelected>>",render);render()
        ttk.Button(self,text="Xem dữ liệu kỹ thuật",command=lambda:text_dialog(self,"So sánh kỹ thuật",json.dumps(data,indent=2))).pack(side="left",padx=14,pady=10)
        ttk.Button(self,text="Đóng",command=self.destroy).pack(side="right",padx=14,pady=10)


class HistoryPage(WorkspacePage):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Lịch sử đánh giá", "Làm mới", self.refresh)
        self.panels = [self.tab(title) for title in ("Phiên đã lưu", "Báo cáo cũ", "Lịch sử quét")]
        self.inputs = []
        self.setup_capture_history(self.panels[0])
        self._setup_legacy(self.panels[1])
        self._setup_scans(self.panels[2])
        self.resize_content(0)
        self.refresh()

    def _filters(self, parent, query, choice, choices, hint, callback):
        controls = tk.Frame(parent, bg=WHITE)
        controls.pack(fill="x", pady=(0, 14))
        ttk.Label(controls, text=hint, style="Panel.TLabel").pack(side="left", padx=(0, 9))
        field = ttk.Entry(controls, textvariable=query, style="Panel.TEntry", width=14)
        field.pack(side="left", fill="x", expand=True)
        field.bind("<Escape>", lambda _: query.set(""))
        box = ttk.Combobox(controls, textvariable=choice, values=choices, state="readonly",
                           style="Panel.TCombobox", width=21)
        box.pack(side="left", padx=(12, 0))
        self.inputs.extend((field, box))
        box.bind("<<ComboboxSelected>>", lambda _: callback())
        query.trace_add("write", lambda *_: callback())
        return field

    def _footer(self, parent):
        footer = tk.Frame(parent, bg=WHITE)
        footer.pack(side="bottom", fill="x")
        line(footer).pack(fill="x", pady=(0, 12))
        return footer

    def setup_capture_history(self, parent):
        self.capture_query = tk.StringVar()
        self.capture_filter = tk.StringVar(value="Tất cả trạng thái")
        self.search = self._filters(parent, self.capture_query, self.capture_filter,
                                    ["Tất cả trạng thái", *HISTORY_FILTERS], "Tên Wi-Fi hoặc mã phiên",
                                    self.render_captures)
        bar = self._footer(parent)
        self.record_count = ttk.Label(bar, style="Note.Panel.TLabel")
        self.record_count.pack(side="left")
        self.view_action = button(bar, "Xem kết quả", self.view_capture, "main")
        self.view_action.pack(side="right", padx=(7, 0))
        self.analyze_action = button(bar, "Phân tích AI", self.analyze_capture)
        self.export_action = button(bar, "Xuất dữ liệu", self.export_capture)
        self.export_action.pack(side="right", padx=(7, 0))
        self.open_action = button(bar, "Mở thư mục", self.open_capture)
        self.open_action.pack(side="right", padx=(7, 0))

        columns = ("Tên Wi-Fi", "Thời gian", "Chế độ", "Chuẩn bảo mật", "Nguồn", "Số khung",
                   "Dữ liệu", "Phân tích AI", "Mức rủi ro")
        visible = ("Tên Wi-Fi", "Thời gian", "Chế độ", "Số khung", "Phân tích AI", "Mức rủi ro")
        self.capture_table = history_table(parent, columns, (124, 147, 86, 80, 106, 168), display=visible)
        self.capture_table.bind("<Double-1>", lambda _: self.view_capture())
        self.capture_table.bind("<Return>", lambda _: self.view_capture())
        self.capture_table.bind("<<TreeviewSelect>>", self._capture_selection)
        self.records = []
        self.capture_rows = {}
        self.capture_sort = (1, True)
        for index, col in enumerate(columns):
            self.capture_table.heading(col, command=lambda i=index: self.sort_captures(i))

    def _capture_selection(self, event=None):
        selected = self.capture_table.selection()
        record = self.capture_rows.get(selected[0]) if selected else None
        for control in (self.view_action, self.export_action, self.open_action):
            control.state(["!disabled" if record else "disabled"])
        if record and (record.ai_status != "AI analysis completed" or record.headline == "Needs review"):
            self.analyze_action.pack(side="right", before=self.export_action, padx=(7, 0))
        else:
            self.analyze_action.pack_forget()

    def _setup_legacy(self, parent):
        self.query = tk.StringVar()
        self.filter = tk.StringVar(value="Tất cả")
        self.risk_filters = {"Tất cả":"", "Rủi ro cao":"High Risk", "Rủi ro trung bình":"Medium Risk",
                             "Rủi ro thấp":"Low Risk", "Chưa phát hiện rủi ro":"No Risk Findings Detected",
                             vi("Insufficient Evidence"):"Insufficient Evidence"}
        self._filters(parent, self.query, self.filter, list(self.risk_filters), "Tên Wi-Fi hoặc BSSID",
                      self._render_legacy)
        bar = self._footer(parent)
        self.legacy_actions = []
        for label, callback, kind in (("Xem báo cáo", self.view, "main"), ("Xuất báo cáo", self.export, "tool"),
                                      ("So sánh", self.compare, "tool"), ("Xóa báo cáo cũ", self.delete, "delete")):
            control = button(bar, label, callback, kind)
            control.pack(side="left" if kind == "delete" else "right", padx=(0, 7) if kind == "delete" else (7, 0))
            self.legacy_actions.append(control)
        self.table = history_table(parent, ("Ngày giờ","Tên Wi-Fi","BSSID","Chế độ","Kết quả chung","Độ đầy đủ","Phân tích AI"),
                                   (147, 132, 149, 105, 192, 117, 130), multiple=True)
        self.table.bind("<Double-1>", lambda _: self.view())
        self.table.bind("<<TreeviewSelect>>", self._legacy_selection)

    def _legacy_selection(self, event=None):
        count = len(self.table.selection())
        for control, enabled in zip(self.legacy_actions, (count == 1, count == 1, count == 2, count > 0)):
            control.state(["!disabled" if enabled else "disabled"])

    def _setup_scans(self, parent):
        bar = self._footer(parent)
        self.scan_count = ttk.Label(bar, style="Note.Panel.TLabel")
        self.scan_count.pack(side="left")
        self.scan_action = button(bar, "Chi tiết lần quét", self.scan_details, "main")
        self.scan_action.pack(side="right", padx=(7, 0))
        self.compare_action = button(bar, "So sánh lần quét", self.compare_scans)
        self.compare_action.pack(side="right")
        self.scans = history_table(parent, ("Thời gian quét","Số BSSID","Nguồn quét","Độ mới"),
                                   (179, 102, 151, 252), multiple=True)
        self.scans.bind("<<TreeviewSelect>>", self._scan_selection)
        self.scans.bind("<Double-1>", lambda _: self.scan_details())

    def _scan_selection(self, event=None):
        count = len(self.scans.selection())
        self.scan_action.state(["!disabled" if count == 1 else "disabled"])
        self.compare_action.state(["!disabled" if count == 2 else "disabled"])

    def resize_content(self, tier):
        for panel in self.panels:
            panel.configure(padx=18 + 3 * tier, pady=16 + 2 * tier)
        for field in self.inputs:
            field.configure(font=(FONT, 10 + tier))
        style = ttk.Style(self)
        style.configure("History.Treeview", background=WHITE, fieldbackground=WHITE, foreground=INK,
                        font=(FONT, 10 + tier), rowheight=41 + 5 * tier, borderwidth=0)
        style.layout("History.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure("History.Treeview.Heading", font=(FONT, 10 + tier, "bold"),
                        background="#EDF5FF", foreground="#33587F", padding=(5, 10 + tier))

    def sort_captures(self, column):
        self.capture_sort = (column, not self.capture_sort[1] if self.capture_sort[0] == column else False)
        self.render_captures()

    def render_captures(self):
        table = self.capture_table
        selected = table.selection()
        table.delete(*table.get_children())
        self.capture_rows = {}
        query, quality = self.capture_query.get().strip().casefold(), self.capture_filter.get()

        def fields(row):
            return (row.name.casefold(), row.sort_date, row.mode.casefold(), row.protocol.casefold(), row.source.casefold(),
                    row.frames, row.quality, row.ai_status.casefold(), ORDER.get(row.displayed_risk, -1))

        column, descending = self.capture_sort
        for row in sorted(self.records, key=lambda row: fields(row)[column], reverse=descending):
            if query not in f"{row.name} {row.identity}".casefold():
                continue
            if quality in HISTORY_FILTERS:
                if not HISTORY_FILTERS[quality](row):
                    continue
            elif quality != "Tất cả trạng thái" and quality != row.quality:
                continue
            key = str(row.folder)
            self.capture_rows[key] = row
            status={"AI analysis completed":"Hoàn tất","AI Input Ready":"Sẵn sàng","AI Model Not Configured":"Chưa chạy",
                    "AI cancelled":"Đã hủy"}.get(row.ai_status,"Cần kiểm tra")
            if row.headline == "Insufficient Evidence":
                status = "Chưa kết luận"
            risk = risk_label(row.displayed_risk)
            stripe = ("stripe",) if len(self.capture_rows) % 2 == 0 else ()
            table.insert("", "end", iid=key, tags=stripe, values=(row.name, _timestamp(row.date), vi(row.mode),
                         row.protocol, vi(row.source), row.frames, vi(row.quality), status, risk))
        if selected and selected[0] in self.capture_rows:
            table.selection_set(selected[0])
        count = len(self.capture_rows)
        total = len(self.records)
        self.record_count.configure(text=f"{count} phiên" if count == total else f"{count} / {total} phiên")
        empty_message(table, "Không có phiên phù hợp. Hãy thử đổi từ khóa hoặc bộ lọc." if total
                      else "Chưa có phiên đánh giá nào được lưu.")
        self._capture_selection()

    def selected_capture(self):
        selection = self.capture_table.selection()
        if not selection:
            messagebox.showinfo("Chọn phiên", "Hãy chọn một phiên trong danh sách.", parent=self)
            return None
        return self.capture_rows[selection[0]]

    def view_capture(self):
        row = self.selected_capture()
        if row:
            self.app.latest_assessment = {"folder": row.folder}
            self.app.show_page("Assessment Results")

    def open_capture(self):
        row = self.selected_capture()
        if row:
            try:
                open_folder(row.folder)
            except OSError as exc:
                messagebox.showerror("Thư mục đánh giá", str(exc), parent=self)

    def export_capture(self):
        row = self.selected_capture()
        if row and self.editable():
            folder = filedialog.askdirectory(parent=self, title="Xuất tệp JSON đã ẩn danh")
            if folder:
                self.run(lambda: export_assessment(row.folder, folder),
                         lambda path: messagebox.showinfo("Gói dữ liệu đã ẩn danh", str(path), parent=self),
                         stage="Đang xuất hồ sơ…")

    def analyze_capture(self):
        row = self.selected_capture()
        if not row or not self.editable():
            return
        if row.ai_status == "AI analysis completed" and row.headline != "Needs review":
            self.view_capture()
            return
        from ai_core.analyzer import is_configured
        if not is_configured():
            messagebox.showinfo("Phân tích AI", "Chưa cấu hình mô hình AI.", parent=self)
            return
        if not local_qwen_enabled() and not messagebox.askyesno("Phân tích dữ liệu đã lưu",
                                    "Gửi phần dữ liệu đã chọn cho dịch vụ AI đã cấu hình? "
                                    "Nhà cung cấp API có thể tính phí cho yêu cầu này.", parent=self):
            return

        def complete(result):
            self.app.latest_assessment = result
            self.refresh()
            self.app.show_page("Assessment Results")

        self.run(lambda: self.app.assessment_library.replay(row.folder, cancel=self.worker.cancel, report=self.worker.report), complete, stage="Đang phân tích bằng AI…")

    def refresh(self):
        if not hasattr(self,"table"):return
        try:
            self.records, warnings = self.app.assessment_library.records()
        except (OSError, ValueError) as exc:
            self.records, warnings = [], [str(exc)]
        self.render_captures()
        self._render_legacy()
        self.scans.delete(*self.scans.get_children())
        self.scan_rows = {}
        for i, scan in enumerate(self.app.service.repository.scans()):
            self.scan_rows[scan["scan_id"]] = scan
            self.scans.insert("", "end", iid=scan["scan_id"], tags=("stripe",) if i % 2 else (),
                              values=(_timestamp(scan["observed_at"]), len(scan["access_points"]),
                                      vi(scan["source_tool"]), vi(scan["freshness"])))
        self.scan_count.configure(text=f"{len(self.scan_rows)} lần quét")
        empty_message(self.scans, "Chưa có lần quét nào được lưu.")
        self._scan_selection()
        self.status.set(f"{len(warnings)} lỗi lưu trữ hoặc lỗi hồ sơ. {warnings[0]}" if warnings else "")

    def _render_legacy(self):
        self.table.delete(*self.table.get_children())
        for row in self.app.service.repository.assessments(self.query.get()):
            if not row["overall_result"].startswith(self.risk_filters.get(self.filter.get(), "")):
                continue
            self.table.insert("", "end", iid=row["assessment_id"],
                              values=(_timestamp(row["created_at"]), row["ssid"] or "Mạng ẩn hoặc nhập tay",
                                      row["bssid"] or "Chưa cung cấp", vi(row["mode"]), vi(row["overall_result"]),
                                      vi(row["completeness"]), vi(row["ai_status"])))
        empty_message(self.table, "Không có báo cáo phù hợp." if self.query.get() or self.filter.get() != "Tất cả"
                      else "Chưa có báo cáo cũ.")
        self._legacy_selection()

    def selected_bundle(self):
        ids=self.table.selection()
        if len(ids)!=1:messagebox.showinfo("Chọn một phiên","Hãy chọn đúng một phiên trong Lịch sử.",parent=self);return None
        return self.app.service.repository.assessment(ids[0])
    def view(self):
        if not self.editable():return
        bundle=self.selected_bundle()
        if bundle:
            self.preview_bundle(bundle)
    def compare(self):
        ids=self.table.selection()
        if len(ids)!=2:messagebox.showinfo("So sánh","Chọn hai phiên của cùng một BSSID.",parent=self);return
        try:
            bundles=sorted((self.app.service.repository.assessment(i) for i in ids),key=lambda b:b["result"]["assessed_at"])
            ComparisonDialog(self,*bundles)
        except ValueError as exc:messagebox.showerror("So sánh",str(exc),parent=self)
    def preview_bundle(self, bundle):
        dialog = tk.Toplevel(self)
        dialog.title("Báo cáo bảo mật cũ")
        dialog.geometry("940x680")
        view = DocumentView(dialog)
        view.pack(fill="both", expand=True, padx=12, pady=12)
        view.set(overview_parts(bundle))
        ttk.Button(dialog, text="Xuất phiên này", command=lambda: self.export_bundle(bundle)).pack(pady=10)

    def export_bundle(self,bundle):
        path=filedialog.asksaveasfilename(parent=self,title="Xuất phiên đã chọn",initialfile="wifi-security-report.pdf",defaultextension=".pdf",filetypes=[("Báo cáo PDF","*.pdf"),("Dữ liệu CSV","*.csv"),("Dữ liệu JSON","*.json")])
        if path:self.run(lambda:export_report(bundle,path),lambda _:self.exported(path),stage="Đang xuất phiên đã chọn")
    def exported(self,path):
        self.status.set("Đã xuất báo cáo.");messagebox.showinfo("Xuất thành công","Đã xuất hồ sơ đến\n"+path,parent=self)
    def export(self):
        bundle=self.selected_bundle()
        if bundle:self.export_bundle(bundle)
    def delete(self):
        ids=self.table.selection()
        if ids and self.editable() and messagebox.askyesno("Xóa mục đã chọn","Xóa phiên đã chọn và phần giải thích của AI? Lịch sử quét vẫn được giữ lại.",parent=self):
            for ident in ids:
                self.app.service.repository.delete_assessment(ident)
                if self.app.result and self.app.result["assessment_id"]==ident:self.app.result=None
            self.refresh()
    def scan_details(self):
        ids=self.scans.selection()
        if len(ids)!=1:return
        scan=self.scan_rows[ids[0]];dialog=tk.Toplevel(self);dialog.title("Chi tiết lần quét đã lưu");dialog.geometry("1040x620")
        ttk.Label(dialog,text=f"{local_time(scan['observed_at'])} — {scan['source_tool']} — {len(scan['access_points'])} BSSID\nĐộ mới · {vi(scan['freshness'])}\nCảnh báo · {'; '.join(scan['warnings']) or 'Không có'}",wraplength=980).pack(anchor="w",padx=12,pady=12)
        table=tree(dialog,["Tên Wi-Fi","BSSID","Bảo mật","Nguồn"],[220,180,220,150])
        for i,ap in enumerate(scan["access_points"]):table.insert("","end",iid=str(i),values=(ap["ssid"] or "Mạng ẩn",ap["bssid"],vi(ap["security"].get("protocol","Chưa rõ")),ap["source_tool"]))
        def details():
            selected=table.selection()
            if selected:
                ap=AccessPoint(**scan["access_points"][int(selected[0])]);detail_dialog(dialog,"Thông tin mạng đã lưu",network_details(ap,scan["freshness"]),raw=ap.to_dict())
        ttk.Button(dialog,text="Chi tiết mạng",command=details).pack(pady=8)
    def compare_scans(self):
        ids=self.scans.selection()
        if len(ids)!=2:messagebox.showinfo("So sánh lần quét","Chọn hai lần quét trong Lịch sử quét.",parent=self);return
        before,after=sorted((self.scan_rows[i] for i in ids),key=lambda r:r["observed_at"])
        a={ap["bssid"]:ap for ap in before["access_points"]};b={ap["bssid"]:ap for ap in after["access_points"]}
        dialog=tk.Toplevel(self);dialog.title("So sánh kết quả quét");dialog.geometry("900x560")
        ttk.Label(dialog,text="Nguồn quét, bộ nhớ đệm và phạm vi thu có thể làm thay đổi kết quả. Khác biệt này chưa chứng minh có tấn công.",wraplength=850).pack(padx=12,pady=12)
        table=tree(dialog,["Wi-Fi và BSSID","Lần trước","Lần sau","Thay đổi"],[300,150,150,190])
        for key in sorted(a.keys()|b.keys()):
            change="Mới ghi nhận" if key not in a else "Không còn thấy" if key not in b else "Thông tin khác nhau" if a[key]["security"]!=b[key]["security"] else "Không đổi"
            table.insert("","end",values=((b.get(key) or a[key])["ssid"]+" / "+key,"Đã ghi nhận" if key in a else "Chưa ghi nhận","Đã ghi nhận" if key in b else "Chưa ghi nhận",change))
