"""User authorization and transient credentials for the two assessment modes."""
import tkinter as tk
from tkinter import ttk

from ai_core.analyzer import local_qwen_enabled
from collector.connected import ConnectedRequest
from collector.connected_nm import CHECK_TYPES, endpoint, valid_wpa_psk


def _password_field(parent):
    row = ttk.Frame(parent)
    row.columnconfigure(0, weight=1)
    entry = ttk.Entry(row, show="*", exportselection=False)
    entry.grid(row=0, column=0, sticky="ew")
    show = tk.BooleanVar(row)
    visibility = ttk.Checkbutton(row, text="Hiện mật khẩu", variable=show,
                                 command=lambda: entry.configure(show="" if show.get() else "*"))
    visibility.grid(row=0, column=1, padx=(8, 0))
    return row, entry, show, visibility


def _password_error(ap, value):
    if not value:
        return "Nhập mật khẩu của mạng đã chọn."
    methods = ap.metadata.get("connected_methods", ())
    if "wpa-psk" in methods and "sae" not in methods and not valid_wpa_psk(value):
        return "Mật khẩu hoặc khóa WPA/WPA2 chưa đúng định dạng. Vui lòng kiểm tra lại."
    return ""


def _show_modal(parent, window, focus):
    window.update_idletasks()
    root = parent.winfo_toplevel()
    x = max(0, root.winfo_rootx() + (root.winfo_width() - window.winfo_reqwidth()) // 2)
    y = max(0, root.winfo_rooty() + (root.winfo_height() - window.winfo_reqheight()) // 2)
    window.geometry(f"+{x}+{y}")
    window.wait_visibility()
    window.grab_set()
    focus.focus_set()
    parent.wait_window(window)


def retry_password_dialog(parent, ap, request, cancelled):
    """Refill only the active request. No password is returned through the UI event queue."""
    if cancelled():
        return False
    window = tk.Toplevel(parent)
    window.title("Nhập lại mật khẩu Wi-Fi")
    window.transient(parent.winfo_toplevel())
    window.resizable(False, False)
    frame = ttk.Frame(window, padding=20)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text=ap.ssid, style="Section.TLabel", wraplength=420).pack(anchor="w")
    ttk.Label(frame, text=ap.bssid, style="Hint.TLabel").pack(anchor="w", pady=(2, 12))
    ttk.Label(frame, text="Chưa kết nối được. Hãy kiểm tra và nhập lại mật khẩu Wi-Fi.",
              wraplength=420).pack(anchor="w")
    row, entry, _, _ = _password_field(frame)
    row.pack(fill="x", pady=(10, 4))
    error = tk.StringVar(frame)
    ttk.Label(frame, textvariable=error, foreground="#A62932", wraplength=420).pack(anchor="w")
    buttons = ttk.Frame(frame)
    buttons.pack(anchor="e", pady=(10, 0))
    submitted = False

    def close(event=None):
        entry.delete(0, tk.END)
        window.destroy()

    def submit(event=None):
        nonlocal submitted
        if cancelled():
            close()
            return
        message = _password_error(ap, entry.get())
        if message:
            error.set(message)
            entry.focus_set()
            return
        request.secret = entry.get()
        submitted = True
        close()

    def check_cancel():
        if cancelled():
            close()
        else:
            window.after(100, check_cancel)

    ttk.Button(buttons, text="Hủy", command=close).pack(side="left", padx=6)
    ttk.Button(buttons, text="Kết nối lại", command=submit, style="Accent.TButton").pack(side="left")
    window.protocol("WM_DELETE_WINDOW", close)
    window.bind("<Escape>", close)
    window.bind("<Return>", submit)
    window.after(100, check_cancel)
    _show_modal(parent, window, entry)
    return submitted


def assessment_dialog(parent, ap, adapter, duration):
    window = tk.Toplevel(parent)
    window.title("Xác nhận đánh giá Wi-Fi")
    window.transient(parent.winfo_toplevel())
    window.resizable(False, False)
    window.configure(background="#F3F6FA")
    frame = ttk.Frame(window, padding=16)
    frame.grid(sticky="nsew")
    frame.columnconfigure(1, weight=1)
    label = ap.security.get("protocol", "Unknown")
    network_hint = ap.metadata.get("connected_security_hint")
    is_open = network_hint == "open" or label.casefold() in {"--", "open"}
    for row, (title, value) in enumerate((
        ("Tên Wi-Fi", ap.ssid or "Mạng ẩn"), ("BSSID", ap.bssid), ("Bảo mật", "Mạng mở" if is_open else ("Chưa rõ" if label == "Unknown" else label)),
        ("Thiết bị USB", f'{adapter["id"]} · {adapter["description"]}'),
    )):
        ttk.Label(frame, text=title).grid(row=row, column=0, sticky="w", padx=(0, 16), pady=2)
        ttk.Label(frame, text=value).grid(row=row, column=1, sticky="w")

    mode = tk.StringVar(frame, "Thụ động")
    ttk.Label(frame, text="Chế độ").grid(row=4, column=0, sticky="w", pady=(12, 2))
    picker = ttk.Combobox(frame, state="readonly", textvariable=mode,
                          values=("Thụ động", "Có kết nối"), width=24)
    picker.grid(row=4, column=1, sticky="ew", pady=(12, 2))
    secret_label = ttk.Label(frame, text="Mật khẩu")
    secret_label.grid(row=5, column=0, sticky="w")
    secret_row, entry, show, visibility = _password_field(frame)
    secret_row.grid(row=5, column=1, sticky="ew", pady=4)
    ttk.Label(frame, text="Thời gian thu (giây)").grid(row=6, column=0, sticky="w", padx=(0, 16), pady=4)
    seconds = tk.StringVar(frame, duration)
    ttk.Spinbox(frame, from_=1, to=300, textvariable=seconds, width=7).grid(row=6, column=1, sticky="w")
    unsupported = not ap.ssid or network_hint == "unsupported"
    notice = tk.StringVar(frame)
    ttk.Label(frame, textvariable=notice, wraplength=520).grid(row=7, column=0, columnspan=2, sticky="w", pady=4)

    options = ttk.Frame(frame)
    options.grid(row=8, column=0, columnspan=2, sticky="w", pady=3)
    local_authorization = tk.BooleanVar(frame, value=False)
    ttk.Checkbutton(options, variable=local_authorization,
                    text="Cho phép Ubuntu hỏi quyền đọc trạng thái Wi-Fi nếu bị giới hạn").grid(
                        row=0, column=0, sticky="w")
    extras = tk.BooleanVar(frame)
    toggle = ttk.Checkbutton(frame, text="Chỉ định các địa chỉ TCP được phép kiểm tra", variable=extras)
    toggle.grid(row=9, column=0, columnspan=2, sticky="w", pady=4)
    table = ttk.Frame(frame)
    table.grid(row=10, column=0, columnspan=2, sticky="ew")
    for col, heading in enumerate(("Mục kiểm tra", "Địa chỉ IP", "Cổng TCP", "Truy cập dự kiến")):
        ttk.Label(table, text=heading).grid(row=0, column=col, sticky="w")
    rows = []
    access = {"Chưa rõ": "unknown", "Cho phép": "allowed", "Bị chặn": "blocked"}
    checks_vi = {"client_isolation": "Cô lập thiết bị", "guest_isolation": "Cô lập mạng khách",
                 "segmentation": "Phân đoạn mạng", "management_exposure": "Kết nối tới cổng quản trị"}
    for row, kind in enumerate(CHECK_TYPES, 1):
        ttk.Label(table, text=checks_vi.get(kind, kind)).grid(row=row, column=0, sticky="w", padx=(0, 10))
        address, port = ttk.Entry(table, width=22), ttk.Entry(table, width=8)
        expected = ttk.Combobox(table, values=list(access), state="readonly", width=13)
        expected.set("Chưa rõ")
        for col, widget in enumerate((address, port, expected), 1):
            widget.grid(row=row, column=col, sticky="w", pady=2, padx=(0, 5))
        rows.append((kind, address, port, expected))
    if local_qwen_enabled():
        ttk.Label(frame,style="Section.TLabel",text="Tự động phân tích bằng Qwen",foreground="#08796D").grid(
            row=13,column=0,columnspan=2,sticky="w",pady=(15,3))
        ttk.Label(frame,style="Hint.TLabel",text="Qwen phân tích cấu hình Wi-Fi trên máy. Kết quả được lưu vào Lịch sử.",wraplength=480).grid(
            row=14,column=0,columnspan=2,sticky="w")
    consent = tk.BooleanVar(frame)
    ttk.Checkbutton(frame, variable=consent, text="Tôi có quyền đánh giá mạng đã chọn và các địa chỉ đã chỉ định.").grid(
        row=11, column=0, columnspan=2, sticky="w", pady=(10, 4))
    confirm = ttk.Frame(frame)
    confirm.grid(row=15, column=0, columnspan=2, sticky="e", pady=(15,0))
    error = tk.StringVar(frame)
    ttk.Label(frame, textvariable=error, foreground="#A62932", wraplength=520).grid(row=12, column=0, columnspan=2, sticky="w")
    result = None

    def refresh(*_):
        connected = mode.get() == "Có kết nối"
        for widget in (secret_label,secret_row,toggle):
            if connected:
                widget.grid()
            else:
                widget.grid_remove()
        if connected and not unsupported and not is_open:
            options.grid()
        else:
            options.grid_remove()
            local_authorization.set(False)
        if not connected:
            extras.set(False)
        if not connected or is_open or unsupported:
            entry.state(["!disabled"])
            entry.delete(0, tk.END)
            entry.state(["disabled"])
            show.set(False)
            entry.configure(show="*")
            visibility.state(["disabled"])
        else:
            entry.state(["!disabled"])
            visibility.state(["!disabled"])
        toggle.state(["!disabled"] if connected and not unsupported else ["disabled"])
        if connected and extras.get() and not unsupported:
            table.grid()
        else:
            table.grid_remove()
        notice.set(
            "Đọc chuẩn bảo mật, phương thức xác thực và mã hóa mà router quảng bá. Không cần mật khẩu." if not connected else
            "Mạng này không hỗ trợ chế độ Có kết nối. Hãy chọn Thụ động." if unsupported else
            "USB sẽ kết nối tạm thời để kiểm tra thêm. Chỉ dùng mạng bạn được phép truy cập." if is_open else
            "USB dùng mật khẩu Wi-Fi để kết nối tạm thời. LukaSec đọc thông số kết nối trên máy, không đăng nhập router. "
            "Mật khẩu không được lưu vào hồ sơ hay gửi cho AI."
        )
        error.set("")

    def close():
        entry.state(["!disabled"])
        entry.delete(0, tk.END)
        window.destroy()

    def submit():
        nonlocal result
        if not consent.get():
            error.set("Hãy xác nhận quyền đánh giá trước khi bắt đầu.")
            return
        try:
            value = int(seconds.get())
            if not 1 <= value <= 300:
                raise ValueError
        except ValueError:
            error.set("Chọn thời gian từ 1 đến 300 giây.")
            return
        request = None
        if mode.get() == "Có kết nối":
            if unsupported:
                error.set("Hãy chọn Thụ động cho mạng ẩn hoặc phương thức xác thực này.")
                return
            if not is_open and (message := _password_error(ap, entry.get())):
                error.set(message)
                entry.focus_set()
                return
            checks = []
            if extras.get():
                try:
                    for kind, address, port, expected in rows:
                        if not address.get().strip() and not port.get().strip():
                            continue
                        number = int(port.get())
                        checks.append({"kind": kind, "address": str(endpoint(address.get().strip(), number)),
                                       "port": number, "expected": access[expected.get()]})
                except ValueError:
                    error.set("Hãy nhập địa chỉ IP đơn hướng và cổng TCP hợp lệ cho từng địa chỉ được chọn.")
                    return
            request = ConnectedRequest("" if is_open else entry.get(), tuple(checks),
                                       allow_local_authorization=not is_open and local_authorization.get())
        result = value, request
        close()

    ttk.Button(confirm, text="Hủy", command=close).pack(side="left", padx=4)
    ttk.Button(confirm, text="Bắt đầu", command=submit, style="Accent.TButton").pack(side="left")
    window.protocol("WM_DELETE_WINDOW", close)
    window.bind("<Escape>", lambda event: close())
    picker.bind("<<ComboboxSelected>>", refresh)
    toggle.configure(command=refresh)
    refresh()
    _show_modal(parent, window, picker)
    return result
