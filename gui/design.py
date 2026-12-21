"""Shared desktop colours, navigation and typography."""
from pathlib import Path
import tkinter as tk
from tkinter import ttk
from PIL import Image, ImageDraw, ImageTk

from config.settings import settings

BRAND = settings.app_name
PAPER = "#F2F7FD"
RAIL = "#FFFFFF"
INK = "#102C4F"
BLUE = "#0868DA"
TEAL = "#087A62"
FONT = "Ubuntu"
NAV = {
    "Wi-Fi Scanner": "Quét Wi-Fi",
    "Assessment Results": "Kết quả",
    "Assessment History": "Lịch sử",
    "Settings": "Cài đặt",
}


def icon(kind, color, size=20):
    canvas = Image.new("RGBA", (96, 96))
    draw = ImageDraw.Draw(canvas)
    def line(*points):
        draw.line(points, fill=color, width=7, joint="curve")
    if kind == "wifi":
        for r in (18, 34, 51):
            draw.arc((48-r, 76-r, 48+r, 76+r), 221, 319, fill=color, width=7)
        draw.ellipse((42, 70, 54, 82), fill=color)
    elif kind == "refresh":
        draw.arc((13, 13, 83, 83), 5, 315, fill=color, width=7)
        line((78, 9), (78, 35), (52, 35))
    elif kind == "info":
        draw.ellipse((10, 10, 86, 86), outline=color, width=7)
        draw.ellipse((43, 26, 53, 36), fill=color)
        line((48, 45), (48, 69))
    elif kind == "usb":
        draw.rounded_rectangle((22, 38, 74, 88), radius=11, outline=color, width=7)
        line((31, 38), (31, 9), (65, 9), (65, 38))
        for x in (42, 54):
            line((x, 18), (x, 27))
        line((39, 63), (57, 63))
    elif kind == "search":
        draw.ellipse((10, 10, 65, 65), outline=color, width=8)
        line((58, 58), (86, 86))
    return ImageTk.PhotoImage(canvas.resize((size,size),Image.Resampling.LANCZOS))


def surface(color, outline=None, canvas=PAPER):
    # Only the centre of this small image stretches. Corners keep their radius.
    tile = Image.new("RGB", (96, 96), canvas)
    ImageDraw.Draw(tile).rounded_rectangle((0, 0, 95, 95), radius=29, fill=color,
                                          outline=outline, width=3)
    return ImageTk.PhotoImage(tile.resize((32, 32), Image.Resampling.LANCZOS))


def apply_theme(root):
    s = ttk.Style(root)
    s.theme_use("clam")
    s.configure(".", font=(FONT, 10), foreground=INK, background=PAPER)
    for widget in ("TFrame", "TLabel", "TCheckbutton", "TLabelframe", "TLabelframe.Label"):
        s.configure(widget, background=PAPER, foreground=INK)
    s.configure("Title.TLabel", font=(FONT,21,"bold"), foreground=INK)
    s.configure("Section.TLabel", font=(FONT,12,"bold"), foreground=INK)
    s.configure("Hint.TLabel", font=(FONT,10), foreground="#526C89")
    s.configure("TButton", padding=(12,8), background="#E1EFFF", foreground="#13549B", borderwidth=0,
                font=(FONT,10,"bold"), focusthickness=1)
    s.map("TButton", background=[("disabled","#E9EFF5"),("active","#CFE5FF")],
          foreground=[("disabled","#8195A9")])
    s.configure("Accent.TButton", background=BLUE,foreground="white", padding=(16,9))
    s.map("Accent.TButton", background=[("disabled","#ADC7E3"),("active","#0056BE")],
          foreground=[("disabled","#F8FBFF"),("!disabled","white")])
    for widget in ("TEntry","TCombobox","TSpinbox"):
        s.configure(widget, padding=6, fieldbackground="white", bordercolor="#CBDCEE", arrowcolor=INK)
    s.map("TCombobox",fieldbackground=[("readonly","white")], foreground=[("readonly",INK)])
    s.configure("Treeview", background="white", fieldbackground="white", borderwidth=0,
                rowheight=36, font=(FONT,10), foreground="#233F5C")
    s.map("Treeview", background=[("selected","#DFEFFF")],foreground=[("selected","#0B519F")])
    s.configure("Treeview.Heading",font=(FONT,10,"bold"),padding=(7,10),background="#EBF4FF",
                foreground="#3C5B7D", borderwidth=0, relief="flat")
    s.map("Treeview.Heading",background=[("active","#DCEEFF")])
    s.configure("TNotebook",background=PAPER, borderwidth=0)
    s.configure("TNotebook.Tab", padding=(12,9), font=(FONT,10,"bold"), background="#E7F1FD",foreground="#496887")
    s.map("TNotebook.Tab", background=[("selected","white")],foreground=[("selected",BLUE)])
    s.configure("Horizontal.TProgressbar",background=BLUE, troughcolor="#E0ECF9",borderwidth=0,thickness=5)
    s.configure("TScrollbar",background="#C2D6EC",troughcolor="#F2F7FD",borderwidth=0,arrowsize=12)


def page_layout(width, height):
    """Keep the page origin fixed when switching sections at the same window size."""
    tier = 4 if width >= 1690 and height >= 1070 else 2 if width >= 1230 and height >= 820 else 0
    margin = max(12 if width < 1050 else 26, (width - 1770) // 2)
    return tier, margin


def align_heading(page, tier, margin):
    page.configure(padding=(margin, 8 + 5 * tier))
    page.heading.configure(font=(FONT, 21 + 2 * tier, "bold"))
    page.heading.master.pack_configure(padx=12, pady=(9 + tier, 12 + 2 * tier))


def _sidebar_styles(app):
    style = ttk.Style(app)
    app.sidebar_tiles = [surface(color, canvas=RAIL) for color in
                         (RAIL, "#EDF5FF", BLUE, "#0756BC", "#EFF6FF", "#DCEBFF", "#075FC9")]
    idle, hover, selected, pressed, status, focus, current = app.sidebar_tiles
    # A solid tint keeps keyboard focus visible without Clam's dotted inset rectangle.
    style.element_create("Nav.surface", "image", idle, ("pressed", pressed),
                         ("selected", "focus", current), ("selected", selected),
                         ("focus", focus), ("active", hover), border=11, padding=0, sticky="nsew")
    style.layout("Nav.TButton", [("Nav.surface", {"sticky": "nsew", "children": [
        ("Button.padding", {"sticky": "nsew", "children": [
            ("Button.label", {"sticky": "nswe"})]})]})])
    style.configure("Nav.TButton", anchor="w", width=0, foreground="#314D6E")
    style.map("Nav.TButton", foreground=[("pressed", RAIL), ("selected", RAIL),
                                         ("focus", "#064B9D"), ("active", "#0759B5")])
    style.element_create("Nav.info", "image", status, border=11, padding=0, sticky="nsew")
    style.layout("Nav.TFrame", [("Nav.info", {"sticky": "nsew"})])


def sidebar(app):
    _sidebar_styles(app)
    rail = tk.Frame(app, bg=RAIL, width=212)
    rail.pack(side="left", fill="y")
    rail.pack_propagate(False)
    tk.Frame(rail, width=1, bg="#DCE8F6").pack(side="right", fill="y")
    logo = Image.open(Path(__file__).with_name("song-ai.png")).convert("RGBA")
    app.window_mark = ImageTk.PhotoImage(logo)
    app.iconphoto(True, app.window_mark)

    def caption(parent, text, color, bg=RAIL):
        return tk.Label(parent, text=text, bg=bg, fg=color, anchor="w", justify="left",
                        bd=0, padx=0, pady=0, highlightthickness=0)

    wordmark = caption(rail, BRAND, "#085FCB")
    wordmark.pack(fill="x")
    subtitle = caption(rail, "Bảo mật Wi-Fi", "#526D8E")
    subtitle.pack(fill="x")
    headings, rules = [], []
    for name, label in NAV.items():
        if name in ("Wi-Fi Scanner", "Settings"):
            rule = tk.Frame(rail, height=1, bg="#DDE9F6")
            rule.pack(fill="x")
            rules.append(rule)
            heading = caption(rail, "ĐÁNH GIÁ" if name == "Wi-Fi Scanner" else "HỆ THỐNG", INK)
            heading.pack(fill="x")
            headings.append(heading)
        control = ttk.Button(rail, text=label, style="Nav.TButton", cursor="hand2",
                             command=lambda page=name: app.show_page(page))
        control.pack(fill="x")
        app._nav_buttons[name] = control

    note = ttk.Frame(rail, style="Nav.TFrame")
    note.pack(side="bottom", fill="x")
    app.model_badge = caption(note, "", "#1059AA", "#F0F6FE")
    app.model_badge.pack(fill="x")
    app.model_note = caption(note, "", "#436586", "#F0F6FE")
    app.model_note.pack(fill="x", pady=(6, 0))
    app.content_area = ttk.Frame(app)
    app.content_area.pack(side="right", fill="both", expand=True)

    def resize(event=None):
        if event and event.widget is not app:
            return
        width = event.width if event else 1000
        height = event.height if event else 635
        # Use both dimensions. A wide, short window must still fit the menu and status.
        rail_width = min(300, max(196, round(width * .18)), 238 + max(0, height - 750) // 6)
        size = min(21, max(15, round(rail_width / 13.8)), max(15, round(height / 49)))
        gap = max(12, min(32, round((height - 390) / 20)))
        pad = min(23, max(11, round(height / 61)))
        spacing = max(2, min(6, round(height / 190)))
        layout = rail_width, size, gap, pad, spacing
        if getattr(rail, "layout", None) == layout:
            return
        rail.layout = layout
        rail.configure(width=rail_width)
        outer = max(10, round(rail_width * .055))
        inner = round(rail_width * .065)
        inset = outer + inner
        wordmark.configure(font=(FONT, -round(size * 1.7), "bold"))
        wordmark.pack_configure(padx=inset, pady=(gap + 8, 3))
        subtitle.configure(font=(FONT, -(size - 2)))
        subtitle.pack_configure(padx=inset)
        for rule in rules:
            rule.pack_configure(padx=inset, pady=(gap + 3, gap))
        for heading in headings:
            heading.configure(font=(FONT, -(size - 2), "bold"))
            heading.pack_configure(padx=inset, pady=(0, gap // 2))
        style = ttk.Style(app)
        style.configure("Nav.TButton", padding=(inner, pad), font=(FONT, -size))
        style.map("Nav.TButton", font=[("selected", (FONT, -size, "bold"))])
        for control in app._nav_buttons.values():
            control.pack_configure(padx=outer, pady=spacing)
        note.configure(padding=(inner, pad + 3))
        note.pack_configure(padx=outer, pady=(gap, outer + 4))
        app.model_badge.configure(font=(FONT, -(size - 1), "bold"))
        app.model_note.configure(font=(FONT, -(size - 2)), wraplength=rail_width - 2 * inset - 2)

    resize()
    app.bind("<Configure>", resize, add="+")


def configure_tabs(parent, name):
    """Use the same underline for all section tabs, with independent sizing per page."""
    s = ttk.Style(parent)
    root = parent.winfo_toplevel()
    s.configure(name + ".TNotebook", borderwidth=0, background=PAPER, tabmargins=(0, 0, 0, 0))
    # Clam otherwise changes the selected tab's padding, shifting the labels on each click.
    if "Report.tab" not in s.element_names():
        def tile(background, stripe):
            panel = Image.new("RGB", (12, 12), background)
            ImageDraw.Draw(panel).rectangle((0, 9, 11, 11), fill=stripe)
            return ImageTk.PhotoImage(panel)
        root.tab_tiles = (tile("white", "white"), tile("white", "#0868DA"),
                          tile("#ECF5FF", "#ABD4FF"), tile("white", "white"))
        idle, selected, hovered, surface = root.tab_tiles
        s.element_create("Report.tab", "image", idle, ("selected", selected),
                         ("active", hovered), border=(1, 1, 1, 3), sticky="nsew")
        s.element_create("Report.surface", "image", surface, border=1, sticky="nsew")
    s.layout(name + ".TNotebook", [("Report.surface", {"sticky": "nswe"})])
    s.layout(name + ".TNotebook.Tab", [("Report.tab", {"sticky": "nswe", "children": [
        ("Notebook.padding", {"sticky": "nswe", "children": [
            ("Notebook.focus", {"sticky": "nswe", "children": [
                ("Notebook.label", {"sticky": ""})]})]})]})])
    s.configure(name + ".TNotebook.Tab", padding=(20, 8), font=(FONT, 10, "bold"),
                foreground="#516B89", focuscolor="#ABCBE9")
    s.map(name + ".TNotebook.Tab", padding=[("selected", (20, 8))],
          foreground=[("disabled", "#7F96AD"), ("selected", "#075AC0"), ("active", "#0C4F94")])
