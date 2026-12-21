"""Nearby network list and grouped metadata, with raw data explicitly optional."""
from dataclasses import asdict
import platform
import tkinter as tk
from tkinter import ttk, messagebox
from application.wifi_evidence.workflow import assess
from secure_wave.collectors.netsh_scanner import scan_netsh
from secure_wave.normalization.evidence import snapshot_for
from secure_wave.application.presentation import local_time, value_text as raw_value_text
from gui.components import Page, detail_dialog
from gui.design import BLUE, FONT, INK, align_heading, page_layout
from gui.pages.scan_design import BORDER, MUTED, WHITE, EmptyNetworks, StepStrip, build_list, configure_styles, text_icon
from gui.assessment_dialog import assessment_dialog, retry_password_dialog
from gui.vietnamese import label as vi
from ai_core.analyzer import local_qwen_enabled

PHY={1:"FHSS",2:"DSSS",3:"Infrared PHY",4:"802.11a / OFDM",5:"802.11b / HR-DSSS",6:"802.11g / ERP",
     7:"802.11n / HT",8:"802.11ac / VHT",9:"802.11ad / DMG",10:"802.11ax / HE",11:"802.11be / EHT"}


def value_text(value):
    return vi(raw_value_text(value))


def standard(ap):
    return PHY.get(ap.metadata.get("phy_type"),ap.metadata.get("radio_type") or "Chưa rõ")


def network_details(ap,freshness="Chưa rõ"):
    m,s=ap.metadata,ap.security
    pmf = [] if ap.source_tool == "nmcli" else [
        ("Hỗ trợ PMF", value_text(s.get("pmf_capable"))), ("Bắt buộc dùng PMF", value_text(s.get("pmf_required")))]
    return [("Thông tin chung",[("Tên Wi-Fi",ap.ssid or "Mạng ẩn"),("BSSID",ap.bssid),
             ("Băng tần",m.get("band") or "Chưa rõ"),("Tần số",str(m["frequency_mhz"])+" MHz" if m.get("frequency_mhz") else "Chưa rõ"),
             ("Kênh",m.get("channel") or "Chưa rõ"),("Chuẩn Wi-Fi và lớp vật lý",standard(ap))]),
            ("Thông tin bảo mật",[("Chuẩn bảo mật",vi(s.get("protocol","Chưa rõ"))),
             ("Xác thực",value_text(s.get("akm_suites")) if s.get("akm_suites") else m.get("authentication_summary") or "Chưa rõ"),
             ("Mã hóa giữa thiết bị và bộ định tuyến",value_text(s.get("pairwise_ciphers"))),
             ("Mã hóa nhóm",value_text(s.get("group_cipher"))),
             ("Thông tin mã hóa",s.get("cipher_summary") or m.get("encryption_summary") or "Chưa có dữ liệu"),
             *pmf,
             ("Quảng bá WPS", "Xem trong kết quả đánh giá" if ap.source_tool == "nmcli" else
              "Phát hiện WPS" if s.get("wps_advertised") is True else "Không ghi nhận trong lần quét này"),
             ("Giải thích", "Chọn Thụ động để xem cấu hình router quảng bá hoặc Có kết nối để kiểm tra thêm phiên USB."
              if ap.source_tool == "nmcli" else
              "Thiếu dữ liệu chưa chứng minh tính năng đã tắt. Quảng bá WPS chưa xác nhận PIN đang hoạt động.")]),
            ("Thông tin tín hiệu",[("RSSI",str(m["rssi_dbm"])+" dBm" if m.get("rssi_dbm") is not None else "Chưa có dữ liệu"),
             ("Chất lượng tín hiệu",str(m["signal_percent"])+" %" if m.get("signal_percent") is not None else "Chưa có dữ liệu"),
             ("Giải thích","Chất lượng tín hiệu là tỷ lệ phần trăm, còn RSSI là công suất thu. Cả hai đều không dùng để xếp mức rủi ro.")]),
            ("Nguồn dữ liệu",[("Công cụ quét",ap.source_tool),("Giao diện mạng",ap.interface_id),("Thời gian ghi nhận",local_time(ap.observed_at)),
             ("Độ mới",freshness),("Cảnh báo","; ".join(ap.warnings) or "Không ghi nhận")])]


class WifiNetworksPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, None)
        configure_styles(self)
        self.linux = platform.system() == "Linux"
        self.duration = tk.StringVar(value="60")
        self.interface = tk.StringVar(value="Chọn thiết bị Wi-Fi" if self.linux else "Tất cả giao diện")
        self.query = tk.StringVar()
        self.adapter_status = tk.StringVar()
        self.heading = ttk.Label(self.bar, text="Quét và phân tích Wi-Fi", style="Title.TLabel")
        self.steps = StepStrip(self.bar)
        self.bar.pack_configure(padx=12, pady=(7, 0))
        self.status_label.pack_configure(padx=12, pady=(4, 12))
        self.status.trace_add("write", self._status_changed)

        # All device actions stay with the selector, including while the list is empty.
        self.device = ttk.Frame(self, style="Scan.TFrame")
        self.device.pack(fill="x", padx=12, pady=(0, 13))
        self.device.columnconfigure(1, weight=1)
        self.device_label = tk.Label(self.device, text="  Thiết bị Wi-Fi", bg=WHITE, fg=INK)
        self.device_label.grid(row=0, column=0, sticky="w", padx=(0, 12))
        self.interfaces = ttk.Combobox(self.device, textvariable=self.interface, style="Scan.TCombobox",
                                       values=[] if self.linux else ["Tất cả giao diện"], state="readonly", width=12)
        self.interfaces.grid(row=0, column=1, sticky="ew", padx=(0, 6))
        self.interfaces.bind("<<ComboboxSelected>>", self.reset_scan)
        self.reload_button = ttk.Button(self.device, text="  Làm mới USB" if self.linux else "  Netsh",
                                        command=self.load_adapters if self.linux else self.netsh,
                                        style="ScanTool.TButton", cursor="hand2")
        self.reload_button.grid(row=0, column=2, padx=4)
        self.info_button = ttk.Button(self.device, text="  Thông tin USB", command=self.adapter_details,
                                      style="ScanTool.TButton", cursor="hand2")
        if self.linux:
            self.info_button.grid(row=0, column=3, padx=4)
        self.scan_button = ttk.Button(self.device, text="  Quét Wi-Fi", command=self.scan,
                                      style="ScanPrimary.TButton", cursor="hand2")
        self.scan_button.grid(row=0, column=4, padx=(9, 0), sticky="ew")
        self.cancel_button = ttk.Button(self.device, text="Dừng", command=self.worker.cancel.set,
                                        style="ScanStop.TButton", cursor="hand2")
        self.adapter_note = tk.Label(self.device, textvariable=self.adapter_status, anchor="w",
                                     justify="left", fg=MUTED, bg=WHITE)
        self.adapter_status.trace_add("write", self._show_note)
        self.interface.trace_add("write", self._list_state)

        self.panel = ttk.Frame(self, style="Scan.TFrame")
        self.panel.pack(fill="both", expand=True, padx=12, pady=(0, 10))
        self.list_header = tk.Frame(self.panel, bg=WHITE)
        self.list_header.pack(fill="x")
        self.list_title = tk.Label(self.list_header, text="Danh sách mạng", bg=WHITE, fg=INK)
        self.list_title.pack(side="left")
        self.count = tk.Label(self.list_header, bg="#E9F3FF", fg="#075BBA", padx=10, pady=3)
        self.count.pack(side="left", padx=12)
        self.search_box = tk.Frame(self.list_header, bg=WHITE, highlightthickness=1, highlightbackground=BORDER)
        self.search_box.pack(side="right")
        self.search_icon = tk.Label(self.search_box, bg=WHITE)
        self.search_icon.pack(side="left", padx=(9, 4))
        self.search = tk.Entry(self.search_box, textvariable=self.query, relief="flat", bg=WHITE,
                               disabledbackground=WHITE, fg=INK, insertbackground=BLUE, bd=0, highlightthickness=0)
        self.search.pack(side="left", fill="x", expand=True, padx=(0, 9), pady=8)
        self.placeholder = tk.Label(self.search_box, text="Tìm theo tên hoặc BSSID", bg=WHITE, fg=MUTED, cursor="xterm")
        for widget in (self.placeholder, self.search_icon):
            widget.bind("<Button-1>", lambda _: self.search.focus_set())
        self.search.bind("<FocusIn>", lambda _: self._search_hint(True))
        self.search.bind("<FocusOut>", lambda _: self._search_hint(False))
        self.search.bind("<Escape>", lambda _: self.query.set(""))
        self.query.trace_add("write", lambda *_: self.refresh())
        tk.Frame(self.panel, bg=BORDER, height=1).pack(fill="x")

        self.selection_box = tk.Frame(self.panel, bg=WHITE)
        tk.Frame(self.selection_box, bg=BORDER, height=1).pack(fill="x", pady=(0, 10))
        summary = tk.Frame(self.selection_box, bg=WHITE)
        summary.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self.selection_title = tk.Label(summary, fg=INK, bg=WHITE, anchor="w", width=1)
        self.selection_title.pack(fill="x")
        self.selection_hint = tk.Label(summary, fg=MUTED, bg=WHITE, anchor="w", justify="left", width=1)
        self.selection_hint.pack(fill="x", pady=(3, 0))
        summary.bind("<Configure>", lambda e: self.selection_hint.configure(wraplength=max(180, e.width-4)))
        self.start_button = ttk.Button(self.selection_box, style="ScanPrimary.TButton", cursor="hand2",
                                       command=self.start_assessment)
        self.start_button.pack(side="right", padx=(6, 0))
        self.detail_button = ttk.Button(self.selection_box, text="Chi tiết", command=self.details,
                                        style="ScanTool.TButton", cursor="hand2")
        self.detail_button.pack(side="right", padx=3)
        self.list_body = tk.Frame(self.panel, bg=WHITE)
        self.list_body.pack(fill="both", expand=True)
        self.table_box = tk.Frame(self.list_body, bg=WHITE)
        self.table = build_list(self.table_box, self.sort)
        self.table.bind("<Double-1>", lambda _: self.details())
        self.table.bind("<<TreeviewSelect>>", self.update_selection)
        self.table.bind("<Return>", lambda _: self.start_button.invoke())
        self.empty = EmptyNetworks(self.list_body)
        self._layout = None
        self.bind("<Configure>", self._resize_scan, add="+")
        self._resize_scan()
        self._last_busy = None
        self.refresh()
        self._adapter_controls()

    def _resize_scan(self, event=None):
        if event and event.widget is not self:
            return
        w, h = (event.width, event.height) if event else (780, 635)
        tier, pad = page_layout(w, h)
        full = w - 2 * pad >= 912 + 48 * tier
        layout = (pad, tier, full)
        if layout == self._layout:
            return
        self._layout = layout
        align_heading(self, tier, pad)
        self.bar.pack_configure(pady=(9 + tier, 0))
        self.heading.pack_forget()
        self.steps.pack_forget()
        self.steps.tier = tier
        self.steps.configure(width=542 + tier * 45, height=36 + tier * 3)
        self.heading.pack(side="left" if full else "top", anchor="nw")
        if full:
            self.steps.pack(side="right")
        else:
            self.steps.pack(fill="x", pady=(5, 0))
        self.steps.draw()
        self.status_label.configure(font=(FONT, 10 + tier))
        self.status_label.pack_configure(pady=(4 + tier, 11 + 2 * tier))
        self.device.configure(padding=(16 + tier * 3, 14 + tier * 2))
        self.device.pack_configure(pady=(0, 13 + tier * 2))
        self.device_label.configure(text="  Thiết bị Wi-Fi" if full else "", font=(FONT, 10 + tier, "bold"))
        self.interfaces.configure(font=(FONT, 10 + tier))
        self.adapter_note.configure(font=(FONT, 10 + tier), wraplength=max(360, w-2*pad-100))
        self.panel.configure(padding=(18 + tier * 3, 12 + tier * 2, 18 + tier * 3, 13 + tier * 2))
        self.list_header.pack_configure(pady=(0, 12 + 2 * tier))
        self.list_title.configure(font=(FONT, 14 + tier, "bold"))
        self.count.configure(font=(FONT, 10 + tier, "bold"))
        self.search.configure(width=24 + tier * 2, font=(FONT, 10 + tier))
        self.placeholder.configure(font=(FONT, 10 + tier))
        self.selection_title.configure(font=(FONT, 12 + tier, "bold"))
        self.selection_hint.configure(font=(FONT, 9 + tier))
        for widget, kind, color in ((self.device_label, "usb", BLUE),
                                    (self.info_button, "info", "#125AAB"), (self.scan_button, "wifi", WHITE),
                                    (self.search_icon, "search", "#5682AD")):
            text_icon(widget, kind, color, 18 + 2 * tier)
        self._refresh_style()
        styles = ttk.Style(self)
        for name in ("ScanPrimary", "ScanTool", "ScanStop"):
            styles.configure(name + ".TButton", font=(FONT, 10 + tier, "bold"), padding=(12 + tier * 2, 10 + tier))
        styles.configure("Scan.TCombobox", padding=(10, 8 + tier))
        styles.configure("Scan.Treeview", font=(FONT, 10 + tier), rowheight=40 + tier * 5)
        styles.configure("Scan.Treeview.Heading", font=(FONT, 10 + tier, "bold"), padding=(6, 11 + tier))
        self._search_hint(self.search.focus_get() == self.search)

    def _search_hint(self, focused):
        self.search_box.configure(highlightbackground=BLUE if focused else BORDER)
        if focused or self.query.get():
            self.placeholder.place_forget()
        else:
            self.placeholder.place(in_=self.search, x=0, rely=.5, anchor="w")

    def _show_note(self, *_):
        if self.adapter_status.get():
            self.adapter_note.grid(row=1, column=0, columnspan=5, sticky="ew", pady=(9, 0))
        else:
            self.adapter_note.grid_remove()

    def _refresh_style(self):
        # Emphasise the next available action, even when no USB adapter is connected.
        need_usb = self.linux and not any(a["bus"] == "USB" for a in self.app.linux_adapters)
        key = (need_usb, self.steps.tier)
        if key != getattr(self, "_refresh_key", None):
            self._refresh_key = key
            self.reload_button.configure(style="ScanPrimary.TButton" if need_usb else "ScanTool.TButton")
            text_icon(self.reload_button, "refresh", WHITE if need_usb else "#125AAB", 18 + 2 * self.steps.tier)

    def _list_state(self, *_):
        result = self.app.scan_result
        total = len(result.access_points) if result else 0
        count = len(self.rows)
        self.count.configure(text=str(count) if total == count else f"{count} / {total}")
        selected_device = self.interface.get().split(" | ", 1)[0]
        adapter = next((a for a in self.app.linux_adapters if a["id"] == selected_device), None)
        ready = not self.linux or (adapter is not None and adapter["bus"] == "USB")
        busy = bool(self.app.job_owner)
        self._refresh_style()
        self.info_button.state(["!disabled" if adapter and not busy else "disabled"])
        self.scan_button.state(["!disabled" if ready and not busy else "disabled"])
        self.search.configure(state="normal" if (total or self.query.get()) and not busy else "disabled")
        self.scan_button.configure(text="  Quét lại" if result else "  Quét Wi-Fi")
        self._search_hint(self.search.focus_get() == self.search)
        if count:
            self.empty.pack_forget()
            self.table_box.pack(fill="both", expand=True)
            self.selection_box.pack(side="bottom", fill="x", before=self.list_body)
            return
        self.selection_box.pack_forget()
        self.table_box.pack_forget()
        self.empty.pack(fill="both", expand=True)
        if self.app.job_owner is self:
            self.empty.show("Đang xử lý", "Danh sách sẽ cập nhật khi tác vụ hoàn tất.")
        elif self.query.get():
            self.empty.show("Không có mạng phù hợp", "Thử tên khác hoặc nhấn Esc trong ô tìm kiếm để xóa bộ lọc.")
        elif result:
            self.empty.show("Chưa tìm thấy mạng Wi-Fi", "Danh sách trống trong lần quét vừa rồi.")
        elif not ready:
            hint = ("Chọn USB Wi-Fi ở phía trên rồi nhấn Quét Wi-Fi." if any(
                a["bus"] == "USB" for a in self.app.linux_adapters) else
                "Kết nối USB Wi-Fi rồi nhấn Làm mới USB.")
            self.empty.show("Chưa chọn thiết bị Wi-Fi", hint)
        else:
            self.empty.show("Sẵn sàng quét Wi-Fi", "Nhấn Quét Wi-Fi để xem danh sách mạng.")

    def _step(self, index):
        self.steps.select(index)

    def _status_changed(self,*args):
        if self.app.job_owner is not self:
            self._step(0)
            return
        stage=self.status.get()
        if any(word in stage for word in ("Qwen","phân tích AI","kết quả và nguồn")):
            self._step(2)
        elif self.app.capture_status=="PREPARING":
            self._step(1)

    def update_selection(self,event=None):
        ap=self.selected()
        busy=bool(self.app.job_owner)
        enabled=local_qwen_enabled()
        self.start_button.configure(text="Bắt đầu phân tích" if enabled else "Bắt đầu đánh giá")
        state = ["!disabled" if ap and not busy else "disabled"]
        self.start_button.state(state)
        self.detail_button.state(state)
        title=(ap.ssid or "Wi-Fi ẩn") if ap else "Chọn một mạng trong danh sách"
        if len(title)>35:
            title=title[:34]+"…"
        self.selection_title.configure(text=title)
        self.selection_hint.configure(text=("Qwen tự phân tích cấu hình Wi-Fi và lưu kết quả trên máy." if enabled
                                            else "AI tự động đang tắt. Bạn vẫn có thể lưu dữ liệu đánh giá.")
                                      if self.linux else "Chọn một mạng để xem kết quả.")

    def _adapter_controls(self):
        if not self.winfo_exists(): return
        busy=bool(self.app.job_owner)
        if busy != self._last_busy:
            self._last_busy=busy
            self.table.configure(selectmode="none" if busy else "browse")
            self.interfaces.configure(state="disabled" if busy else "readonly")
            self.reload_button.state(["disabled" if busy else "!disabled"])
            if self.app.job_owner is self:
                self.scan_button.grid_remove()
                self.cancel_button.grid(row=0, column=4, padx=(9, 0), sticky="ew")
            else:
                self.cancel_button.grid_remove()
                self.scan_button.grid()
            self._list_state()
            self.update_selection()
        self.after(180,self._adapter_controls)

    def choose_partial(self):
        dialog=tk.Toplevel(self);dialog.title('Chưa đủ bằng chứng');dialog.transient(self.winfo_toplevel())
        answer=['cancel']
        ttk.Label(dialog,text='Không thu được đầy đủ dữ liệu.\nChưa có dữ liệu thụ động.',padding=16).pack()
        def choose(value):
            answer[0]=value
            dialog.destroy()
        for label,value in [('Thu lại','retry'),('Tiếp tục với dữ liệu kết nối','partial'),('Hủy đánh giá','cancel')]:
            button=ttk.Button(dialog,text=label,command=lambda v=value:choose(v));button.pack(fill='x',padx=16,pady=4)
            if value=='retry' and getattr(self,'_partial_retries',0)>=1: button.state(['disabled'])
        def cancel_check():
            if self.worker.cancel.is_set() or self.app.closing: choose('cancel')
            elif dialog.winfo_exists(): dialog.after(100,cancel_check)
        dialog.protocol('WM_DELETE_WINDOW',lambda:choose('cancel'));dialog.grab_set();dialog.after(100,cancel_check)
        self.wait_window(dialog)
        if answer[0]=='retry': self._partial_retries=getattr(self,'_partial_retries',0)+1
        return answer[0]

    def sort(self, column):
        rows = self.table.get_children()
        reverse = getattr(self, "sort_column", None) == column and not getattr(self, "sort_reverse", False)
        def key(row):
            value = self.table.set(row, column)
            try: return (0, float(value.split()[0]))
            except (ValueError, IndexError): return (1, value.casefold())
        for index, row in enumerate(sorted(rows, key=key, reverse=reverse)):
            self.table.move(row, "", index)
            self.table.item(row, tags=("alternate",) if index % 2 else ())
        self.sort_column, self.sort_reverse = column, reverse
    def load_adapters(self):
        from collector.linux import discover_adapters
        def loaded(adapters):
            self.app.linux_adapters = adapters
            self.interfaces.configure(values=[a["id"]+" | "+a["bus"]+" | "+a["description"] for a in adapters])
            self.reset_scan()
            usb = [i for i, adapter in enumerate(adapters) if adapter["bus"] == "USB"]
            if len(usb) == 1 and not self.app.closing and not self.worker.cancel.is_set():
                self.interfaces.current(usb[0])
                self.scan()
            else:
                self.interface.set("Chọn thiết bị Wi-Fi")
                self.status.set("Chọn USB Wi-Fi rồi nhấn Quét Wi-Fi." if usb else
                                "Chưa tìm thấy USB Wi-Fi. Cắm thiết bị rồi nhấn Làm mới USB.")
        self.run(lambda: discover_adapters(self.worker.cancel), loaded, stage="Đang tìm thiết bị Wi-Fi…")
    def reset_scan(self, event=None):
        self.app.selected_adapter = self.app.selected_ap = self.app.scan_result = None
        self.adapter_status.set("")
        if self.query.get():
            self.query.set("")  # The trace refreshes the list with the new device.
        else:
            self.refresh()

    def adapter_details(self):
        ident = self.interface.get().split(" | ", 1)[0]
        adapter = next((a for a in self.app.linux_adapters if a["id"] == ident), None)
        if adapter:
            detail_dialog(self, "Chi tiết thiết bị", [("Thiết bị cục bộ (không xuất)", [(k, str(v)) for k,v in adapter.items()])], raw=adapter)
    def scan(self):
        chosen=self.interface.get();ident=None if chosen=="Tất cả giao diện" else chosen.split(" | ",1)[0]
        if self.linux:
            if not self.editable():
                return
            if not any(a["id"] == ident and a["bus"] == "USB" for a in self.app.linux_adapters):
                self.status.set("Hãy chọn một USB Wi-Fi.")
                return
            self.reset_scan()
        if self.linux:
            from collector.recovery import scan_with_recovery
            def collect():
                result=scan_with_recovery(ident,self.worker.cancel,self.worker.report)
                if self.worker.cancel.is_set(): raise InterruptedError('Đã hủy quét')
                self.app.service.repository.save_scan(asdict(result))
                return result
            self.run(collect,self.scanned,stage='Đang kiểm tra USB và quét Wi-Fi…')
        else:
            self.run(lambda:self.app.service.scan(ident,self.worker.cancel),self.scanned,stage="Đang quét mạng")
    def netsh(self):
        def collect():
            result=scan_netsh();self.app.service.repository.save_scan(asdict(result));return result
        self.run(collect,self.scanned,stage="Đang đọc dữ liệu Netsh, có thể từ bộ nhớ đệm")
    def scanned(self,result):
        if self.linux and result.access_points and result.access_points[0].interface_id != self.interface.get().split(" | ", 1)[0]:
            self.status.set("Thiết bị đã thay đổi. Hãy quét lại.")
            return
        self.adapter_status.set("")
        self.app.scan_result=result
        if self.linux:
            self.app.linux_adapters = result.interfaces
            ident = result.access_points[0].interface_id if result.access_points else self.interface.get().split(" | ", 1)[0]
            self.app.selected_adapter = next((a for a in result.interfaces if a["id"] == ident), None)
        else:
            self.interfaces.configure(values=["Tất cả giao diện"]+[i["id"]+" | "+i["description"] for i in result.interfaces])
        self.refresh()

    def refresh(self):
        previous = self.selected() if hasattr(self,"rows") else None
        self.table.delete(*self.table.get_children())
        self.rows={}
        result=self.app.scan_result
        if not result:
            if not self.app.job_owner:
                self.status.set("Chỉ đánh giá các mạng bạn được phép kiểm tra.")
            self._list_state()
            self.update_selection()
            return
        for i,ap in enumerate(result.access_points):
            if self.query.get().casefold() not in ((ap.ssid or "")+ap.bssid).casefold():
                continue
            m=ap.metadata
            key=str(i)
            self.rows[key]=ap
            signal=(str(m["signal_percent"])+" %") if m.get("signal_percent") is not None else (str(m["rssi_dbm"])+" dBm") if m.get("rssi_dbm") is not None else "—"
            self.table.insert("","end",iid=key,values=(ap.ssid or "Wi-Fi ẩn",vi(ap.security.get("protocol","—")),
                              signal,m.get("band") or "—",m.get("channel") or "—",ap.bssid),
                              tags=("alternate",) if len(self.rows)%2==0 else ())
            if previous and previous.bssid==ap.bssid:
                self.table.selection_set(key)
        if not self.app.job_owner:
            self.status.set("Chọn mạng để phân tích hoặc nhấp đúp để xem chi tiết." if self.rows else
                            "Chỉ đánh giá các mạng bạn được phép kiểm tra.")
        self._list_state()
        self.update_selection()
    def selected(self):
        ids=self.table.selection();return self.rows.get(ids[0]) if ids else None
    def details(self):
        ap=self.selected()
        if ap:detail_dialog(self,"Chi tiết mạng",network_details(ap,self.app.scan_result.freshness),raw=asdict(ap))
    def start_assessment(self):
        if not self.editable():
            return
        ap = self.selected()
        if not self.linux:
            if ap:
                self.app.selected_ap = ap
                self.change_snapshot(snapshot_for(ap))
                self.app.show_page("Security Assessment")
            return
        adapter = self.app.selected_adapter
        if not ap or not adapter or adapter["bus"] != "USB" or ap.interface_id != adapter["id"]:
            self.status.set("Chọn một điểm truy cập từ kết quả quét bằng USB.")
            return
        selection = assessment_dialog(self, ap, adapter, self.duration.get())
        if selection is None:
            return
        duration, connected = selection
        self.duration.set(str(duration))
        self.app.selected_ap = ap
        self.app.capture_status = "PREPARING"

        def complete(result):
            self.app.latest_assessment = result
            self.app.capture_status = "CAPTURED"
            self.status.set("Đã lưu phiên đánh giá.")
            self._step(3)
            self.adapter_status.set("Đã lưu dữ liệu và khôi phục USB.")
            if not self.app.closing:
                self.app.show_page("Assessment Results")

        def failed(exc):
            self.app.capture_status = "CANCELLED" if isinstance(exc, InterruptedError) else "ERROR"
            detail = getattr(exc, "assessment_detail", str(exc))
            outcome=getattr(exc,'usb_reception',{}).get('outcome')
            self.adapter_status.set("Đã hủy · USB sẽ được kiểm tra ở lần đánh giá tiếp theo" if isinstance(exc,InterruptedError) else
                                    "Chưa nhận được tín hiệu của mạng đã chọn" if outcome=='target_not_observed' else
                                    "Không đọc được bộ đếm của USB" if outcome=='rx_counter_unavailable' else
                                    "USB chưa nhận được dữ liệu" if outcome=='rx_silent' else "Cần kiểm tra lại USB Wi-Fi")
            if outcome in ("rx_silent","rx_counter_unavailable"):
                detail += "\nKhông tự khôi phục được thiết bị. Hãy thử lại hoặc cắm lại USB nếu cần."
            if isinstance(exc,InterruptedError):
                detail="Đã dừng thu dữ liệu."
            elif "profile_read_failed" in detail:
                self.adapter_status.set("Không đọc được thông tin kết nối tạm thời.")
                detail = "LukaSec không đọc được hồ sơ kết nối tạm thời trên Ubuntu. Hãy kiểm tra quyền truy cập NetworkManager."
            elif "authentication_unconfirmed" in detail:
                self.adapter_status.set("USB chưa xác thực được kết nối Wi-Fi.")
                detail = "Ubuntu chưa xác nhận được kết nối Wi-Fi. Hãy kiểm tra lại mạng đã chọn."
            elif "NO_EVIDENCE" in detail:
                detail="Chưa nhận được bản tin của mạng đã chọn. Hãy quét lại hoặc kiểm tra USB Wi-Fi.\n\n"+detail
            self.status.set(detail.splitlines()[0][:160])
            if not self.app.closing and not isinstance(exc, InterruptedError):
                messagebox.showerror("Chưa thể đánh giá", detail, parent=self)

        self._partial_retries=0
        arguments = {}
        if connected is not None:
            arguments["connected_request"] = connected
            arguments["decide_partial"] = lambda reason: self.worker.ask(self.choose_partial)
            if connected.secret:
                def prompt():
                    return retry_password_dialog(self, ap, connected,
                                                 lambda: self.worker.cancel.is_set() or self.app.closing)
                arguments["retry_password"] = lambda: self.worker.ask(prompt)
        if local_qwen_enabled():
            arguments["auto_analyze"] = True
        def progress(stage):
            messages = {
                "Preparing Capture":"Đang chuẩn bị thu dữ liệu…",
                "Connecting selected USB to the confirmed AP":"Đang xác thực kết nối Wi-Fi bằng USB…",
                "Checking selected network...":"Đang xác nhận mạng đã chọn…",
                "Authorizing monitor mode on the selected USB adapter":"Hãy xác thực quyền sử dụng USB nếu Ubuntu yêu cầu.",
                "Verifying target beacon...":"Đang kiểm tra tín hiệu quảng bá của điểm truy cập…",
                "Automatically recovering adapter...":"Đang khôi phục thiết bị USB…",
                "Extracting Security Features":"Đang đọc thông số bảo mật…",
                "Building Compact Evidence":"Đang chuẩn hóa dữ liệu…",
                "Retrieving Knowledge":"Đang tra cứu cơ sở tri thức…",
                "Validating assessment output...":"Đang kiểm tra dữ liệu thu được…",
                "Publishing Assessment":"Đang lưu bản ghi…",
            }
            stage=messages.get(stage,stage).replace("Collecting Evidence ·","Đang thu dữ liệu ·").replace("; file ", " · ")
            self.worker.report(stage)
        if not self.run(lambda: assess(adapter, ap, self.worker.cancel, progress, duration, **arguments),
                        complete, error=failed, stage="Đang chuẩn bị thu dữ liệu…") and connected is not None:
            connected.take_secret()
