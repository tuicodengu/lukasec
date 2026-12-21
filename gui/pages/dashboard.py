"""Entry points and read-only summaries of saved wireless assessments."""

import platform
from tkinter import ttk

from ai_core.analyzer import is_configured
from collector.reader import tool
from gui.components import Page, tree
from gui.vietnamese import label as vi
from secure_wave.application.presentation import local_time


class DashboardPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Tổng quan")
        self.button("Quét Wi-Fi", lambda: app.show_page("Wi-Fi Scanner"))
        self.button("Xem lịch sử", lambda: app.show_page("Assessment History"))
        cards = ttk.Frame(self)
        cards.pack(fill="x", padx=12, pady=12)
        self.cards = []
        for i, label in enumerate(("Mạng trong lần quét cuối", "Phiên đã lưu", "Đã phân tích AI")):
            box = ttk.LabelFrame(cards, text=label, padding=12)
            box.grid(row=0, column=i, sticky="nsew", padx=4)
            cards.columnconfigure(i, weight=1)
            value = ttk.Label(box, text="0", style="Section.TLabel")
            value.pack(anchor="w")
            self.cards.append(value)
        self.capabilities = ttk.Label(self, style="Hint.TLabel", wraplength=830)
        self.capabilities.pack(anchor="w", padx=16, pady=8)
        ttk.Label(self, text="Đánh giá gần đây", style="Section.TLabel").pack(anchor="w", padx=16, pady=(14, 5))
        self.recent = tree(self, ["Tên Wi-Fi", "Thời gian", "Dữ liệu", "Phân tích AI"],
                           [200, 165, 175, 200])
        self.recent.bind("<Double-1>", self.open_recent)
        self.records = {}
        self.refresh()

    def refresh(self):
        scans = self.app.service.repository.scans(limit=1)
        try:
            records, warnings = self.app.assessment_library.records()
        except (OSError, ValueError) as exc:
            records, warnings = [], [str(exc)]
        values = (len(scans[0]["access_points"]) if scans else 0, len(records),
                  sum(row.ai_status == "AI analysis completed" for row in records))
        for label, count in zip(self.cards, values):
            label.configure(text=str(count))
        try:
            tool("tshark")
            tshark_status = "TShark sẵn sàng"
        except RuntimeError:
            tshark_status = "Thiếu TShark"
        ai_status = "AI đã cấu hình" if is_configured() else "AI đang tắt"
        self.capabilities.configure(text=f"{platform.system()} · {tshark_status} · {ai_status}")
        self.recent.delete(*self.recent.get_children())
        self.records = {str(row.folder): row for row in records[:8]}
        for key, row in self.records.items():
            self.recent.insert("", "end", iid=key,
                               values=(row.name, local_time(row.date), vi(row.quality), vi(row.ai_status)))
        if warnings:
            self.status.set(f"{len(warnings)} lỗi lưu trữ hoặc lỗi hồ sơ. Mở Lịch sử để xem chi tiết.")
        else:
            self.status.set("Chưa có phiên đánh giá." if not records else "Nhấp đúp vào một phiên để xem kết quả.")

    def open_recent(self, _event=None):
        selected = self.recent.selection()
        if selected:
            self.app.latest_assessment = {"folder": self.records[selected[0]].folder}
            self.app.show_page("Assessment Results")
