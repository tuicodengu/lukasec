"""Main application window: sidebar navigation + page switching."""

from __future__ import annotations

import os
import platform
import tkinter as tk
from tkinter import ttk

from config.settings import settings
from gui.design import apply_theme, sidebar, BRAND, NAV
from ai_core.analyzer import get_analyzer, local_qwen_enabled, is_configured
from application.wifi_evidence.library import AssessmentLibrary
from application.wifi_evidence.storage import AssessmentStorage
from gui.pages.results import ResultsPage
from gui.pages.scanner import WifiNetworksPage
from gui.pages.assessment import AssessmentPage
from gui.pages.history import HistoryPage
from gui.pages.settings import SettingsPage
from gui.pages.devices import DevicesPage
from secure_wave.application.service import AnalyzerService
from database.edition_repository import EditionRepository
from utils.logger import get_logger

logger = get_logger(__name__)

NAV_ITEMS = list(NAV)

PAGE_CLASSES = {
    "Wi-Fi Scanner": WifiNetworksPage,
    "Assessment Results": ResultsPage,
    "Security Assessment": AssessmentPage,
    "Local Devices": DevicesPage,
    "Assessment History": HistoryPage,
    "Settings": SettingsPage,
}


class MainWindow(tk.Tk):
    def __init__(self):
        super().__init__(className=BRAND)
        self.title(f"{BRAND}  ·  Phân tích bảo mật Wi-Fi")
        width, height = min(1240, self.winfo_screenwidth()-50), min(800, self.winfo_screenheight()-90)
        self.geometry(f"{width}x{height}")
        self.minsize(1000, 635)
        apply_theme(self)
        self.service = AnalyzerService(EditionRepository(settings.db_path))
        self.scan_result = self.snapshot = self.result = self.ai_analysis = self.selected_ap = None
        self.job_owner = None
        self.linux_adapters = []
        self.selected_adapter = None
        self.capture_status = "IDLE"
        self.closing = False

        self._pages: dict[str, tk.Frame] = {}
        self._nav_buttons: dict[str, ttk.Button] = {}
        self._current_page: str | None = None

        self.assessment_storage = AssessmentStorage()
        self.assessment_library = AssessmentLibrary(self.assessment_storage)
        self.latest_assessment = None
        self._build_layout()
        start_page = os.getenv("SECURE_WAVE_START_PAGE")
        self.presentation = start_page == "demo"
        if start_page in {"results", "demo"}:
            self.show_page("Assessment Results")
        else:
            self.show_page("Wi-Fi Scanner")
            if platform.system() == "Linux":
                scanner = self._pages["Wi-Fi Scanner"]
                self.after_idle(lambda: scanner.load_adapters() if scanner.winfo_exists() else None)
        self.protocol("WM_DELETE_WINDOW", self._close)

    def _close(self):
        if self.closing:
            return
        if self.job_owner:
            from tkinter import messagebox
            if not messagebox.askyesno("Đang xử lý", "Đóng ứng dụng khi tác vụ chưa hoàn tất? Yêu cầu AI đã gửi vẫn có thể bị tính phí.", parent=self):
                return
            self.job_owner.worker.cancel.set()
            self.closing = True
            self.title(f"{BRAND} — đang hủy và khôi phục thiết bị…")
            self._wait_for_close()
        else:
            self.destroy()

    def _wait_for_close(self):
        if self.job_owner:
            self.after(100, self._wait_for_close)
        else:
            self.destroy()

    # -- layout ------------------------------------------------------------------
    def _build_layout(self):
        sidebar(self)
        self.update_model_badge()

    def update_model_badge(self):
        local = local_qwen_enabled()
        self.model_badge.configure(text="Qwen3 · 1.7B" if local else "API bên ngoài" if is_configured() else "AI đang tắt")
        if local:
            provider = get_analyzer()
            lora = "LoRA đang hoạt động" if provider.adapter_layers else "LoRA · Nạp khi phân tích"
            self.model_note.configure(text=f"Tự động · {provider.device_label}\n{lora}")
        else:
            self.model_note.configure(text="Chỉ chạy khi xác nhận" if is_configured() else "Bật lại trong Cài đặt")

    # -- navigation ------------------------------------------------------------
    def show_page(self, name: str) -> None:
        name = {"WiFi Networks": "Wi-Fi Scanner", "History": "Assessment History",
                "Reports": "Assessment History"}.get(name, name)
        if name not in PAGE_CLASSES:
            logger.warning("Unknown page requested: %s", name)
            return

        if self._current_page:
            self._pages[self._current_page].pack_forget()

        if name not in self._pages:
            page_cls = PAGE_CLASSES[name]
            self._pages[name] = page_cls(self.content_area, self)
        else:
            refresher = getattr(self._pages[name], "refresh", None) or getattr(
                self._pages[name], "refresh_from_db", None
            )
            if refresher:
                try:
                    refresher()
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Refresh failed for page %s: %s", name, exc)

        self._pages[name].pack(fill="both", expand=True)
        for key, control in self._nav_buttons.items():
            control.state(["selected" if name == key else "!selected"])
        self._current_page = name
        self.update_model_badge()
