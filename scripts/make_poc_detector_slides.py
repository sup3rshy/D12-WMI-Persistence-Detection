"""Build the PoC + detector core-engine slide section.

Run from the repo root:
    python3 scripts/make_poc_detector_slides.py
Output:
    reports/slides/D12-PoC-Detector-Core-Engine.pptx
"""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "reports" / "slides" / "D12-PoC-Detector-Core-Engine.pptx"

# --------------------------------------------------------------------------- #
# design tokens
# --------------------------------------------------------------------------- #
BG = RGBColor(0x0B, 0x0D, 0x12)
PANEL = RGBColor(0x12, 0x19, 0x23)
PANEL2 = RGBColor(0x0F, 0x15, 0x1E)
BORDER = RGBColor(0x2A, 0x34, 0x41)
ORANGE = RGBColor(0xE0, 0x8A, 0x2E)
ORANGE_DARK = RGBColor(0x3A, 0x25, 0x12)
CYAN = RGBColor(0x4D, 0xB8, 0xE8)
GREEN = RGBColor(0x4C, 0xC3, 0x8A)
RED = RGBColor(0xE0, 0x6C, 0x5A)
TEXT = RGBColor(0xF2, 0xF4, 0xF7)
MUTED = RGBColor(0x9A, 0xA4, 0xB2)
DIM = RGBColor(0x6B, 0x72, 0x80)

FONT = "Arial"
MONO = "Consolas"
SW, SH = Inches(13.333), Inches(7.5)

prs = Presentation()
prs.slide_width = SW
prs.slide_height = SH


def _set_run(run, size: float, color: RGBColor, bold: bool = False, font: str = FONT) -> None:
    run.font.size = Pt(size)
    run.font.color.rgb = color
    run.font.bold = bold
    run.font.name = font


def add_bg(slide) -> None:
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, SW, SH)
    shape.fill.solid()
    shape.fill.fore_color.rgb = BG
    shape.line.fill.background()
    # subtle top hairline
    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, SW, Pt(2))
    line.fill.solid()
    line.fill.fore_color.rgb = BORDER
    line.line.fill.background()


def add_text(
    slide,
    x,
    y,
    w,
    h,
    lines,
    size=12,
    color=TEXT,
    bold=False,
    align=PP_ALIGN.LEFT,
    anchor=MSO_ANCHOR.TOP,
    font=FONT,
    line_spacing=1.0,
    space_after=3,
):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = 0
    tf.margin_right = 0
    tf.margin_top = 0
    tf.margin_bottom = 0
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = line_spacing
        p.space_after = Pt(space_after)
        if isinstance(line, list):
            for part in line:
                text, part_color, part_bold, part_size = part
                run = p.add_run()
                run.text = text
                _set_run(run, part_size, part_color, part_bold, font)
        else:
            run = p.add_run()
            run.text = str(line)
            _set_run(run, size, color, bold, font)
    return box


def add_kicker(slide, text: str, color: RGBColor = ORANGE) -> None:
    add_text(slide, 0.65, 0.34, 11.8, 0.3, [text.upper()], 10, color, True, line_spacing=1.0)


def add_title(slide, title: str, subtitle: str | None = None, size: float = 30) -> None:
    add_text(slide, 0.65, 0.68, 12.0, 0.62, [title], size, TEXT, True, line_spacing=0.95)
    if subtitle:
        add_text(slide, 0.65, 1.33, 11.9, 0.4, [subtitle], 12, MUTED, False, line_spacing=1.0)


def add_footer(slide, number: int) -> None:
    add_text(
        slide,
        0.65,
        7.12,
        8.0,
        0.22,
        ["D12 - WMI Event Subscription Persistence"],
        8.5,
        DIM,
    )
    add_text(slide, 11.6, 7.12, 1.1, 0.22, [f"{number:02d}"], 8.5, DIM, align=PP_ALIGN.RIGHT)


def add_box(
    slide,
    x,
    y,
    w,
    h,
    fill=PANEL,
    border=BORDER,
    radius=0.08,
    line_width=1.0,
):
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.adjustments[0] = radius
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    shape.line.color.rgb = border
    shape.line.width = Pt(line_width)
    return shape


def add_card(
    slide,
    x,
    y,
    w,
    h,
    title: str,
    body: str | list[str],
    *,
    tag: str | None = None,
    accent: RGBColor = CYAN,
    fill=PANEL,
    border=BORDER,
    title_size=15,
    body_size=11,
    title_color=TEXT,
    body_color=MUTED,
):
    add_box(slide, x, y, w, h, fill=fill, border=border)
    if tag:
        add_text(slide, x + 0.18, y + 0.14, w - 0.36, 0.22, [tag.upper()], 8.5, accent, True)
        title_y = y + 0.38
    else:
        title_y = y + 0.18
    add_text(slide, x + 0.18, title_y, w - 0.36, 0.4, [title], title_size, title_color, True, line_spacing=0.95)
    body_lines = [body] if isinstance(body, str) else body
    add_text(
        slide,
        x + 0.18,
        title_y + 0.42,
        w - 0.36,
        h - (title_y - y) - 0.52,
        body_lines,
        body_size,
        body_color,
        line_spacing=1.02,
        space_after=2,
    )


def add_chip(slide, x, y, w, text: str, color: RGBColor = CYAN) -> None:
    add_box(slide, x, y, w, 0.32, fill=PANEL2, border=BORDER)
    add_text(slide, x, y + 0.02, w, 0.26, [text], 9.5, color, True, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)


def add_arrow(slide, x, y, w, h=0.18, color=DIM) -> None:
    shape = slide.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()


def add_table(slide, x, y, w, h, data, col_widths, *, font_size=10.5, header_color=ORANGE, first_col_color=TEXT):
    rows, cols = len(data), len(data[0])
    shape = slide.shapes.add_table(rows, cols, Inches(x), Inches(y), Inches(w), Inches(h))
    table = shape.table
    table.first_row = True
    table.horz_banding = False
    for j, width in enumerate(col_widths):
        table.columns[j].width = Inches(width)
    header_height = 0.44
    body_height = max(0.30, (h - header_height) / max(1, rows - 1))
    table.rows[0].height = Inches(header_height)
    for i in range(1, rows):
        table.rows[i].height = Inches(body_height)
    for i, row in enumerate(data):
        for j, value in enumerate(row):
            cell = table.cell(i, j)
            cell.margin_left = Inches(0.06)
            cell.margin_right = Inches(0.06)
            cell.margin_top = Inches(0.03)
            cell.margin_bottom = Inches(0.03)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.fill.solid()
            cell.fill.fore_color.rgb = PANEL2 if i == 0 else (PANEL if i % 2 else RGBColor(0x0E, 0x14, 0x1D))
            tf = cell.text_frame
            tf.word_wrap = True
            p = tf.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT
            run = p.add_run()
            run.text = str(value)
            _set_run(run, font_size, header_color if i == 0 else (first_col_color if j == 0 else MUTED), i == 0 or j == 0)
    return table


def add_bar(slide, x, y, w, h, score: int, color: RGBColor, label: str | None = None) -> None:
    add_box(slide, x, y, w, h, fill=PANEL2, border=BORDER, radius=0.2)
    add_box(slide, x, y, max(0.06, w * score / 100), h, fill=color, border=color, radius=0.2)
    if label:
        add_text(slide, x + w + 0.08, y - 0.04, 0.8, 0.28, [label], 10, color, True)


def add_notes(slide, text: str) -> None:
    slide.notes_slide.notes_text_frame.text = text


# --------------------------------------------------------------------------- #
# 01 - title
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "NT230 • DEV TRACK • D12")
add_text(slide, 0.65, 1.1, 10.7, 1.9, ["PoC & Detector", "Core Engine"], 44, TEXT, True, line_spacing=0.92)
add_text(
    slide,
    0.65,
    3.25,
    10.4,
    0.8,
    ["T1546.003 - WMI Event Subscription Persistence"],
    19,
    ORANGE,
    True,
)
add_text(
    slide,
    0.65,
    3.85,
    10.2,
    0.9,
    ["Từ PoC vô hại trong VM snapshot đến detector giải thích được từng điểm rủi ro."],
    13,
    MUTED,
)
# small agenda to use the right side of the title slide
add_text(slide, 9.55, 1.15, 3.1, 0.25, ["NỘI DUNG"], 8.5, DIM, True)
add_text(slide, 9.55, 1.48, 3.2, 0.3, ["01  PoC"], 14, ORANGE, True)
add_text(slide, 9.55, 1.88, 3.2, 0.3, ["02  Detector core engine"], 12, CYAN, True)
for i, (label, color) in enumerate(
    (("40 scenario", CYAN), ("14 rule", ORANGE), ("6 lớp tín hiệu", GREEN), ("56 test", MUTED))
):
    add_chip(slide, 0.65 + i * 1.75, 5.25, 1.55, label, color)
# object chain
for i, (name, color) in enumerate(
    (("__EventFilter", CYAN), ("Binding", ORANGE), ("__EventConsumer", CYAN))
):
    x = 8.25 + i * 1.55
    add_box(slide, x, 6.2, 1.35, 0.42, fill=PANEL, border=color)
    add_text(slide, x, 6.26, 1.35, 0.3, [name], 8.5, color, True, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    if i < 2:
        add_arrow(slide, x + 1.38, 6.32, 0.15, 0.14, color)
add_text(slide, 0.65, 6.2, 7.0, 0.5, ["Filter + Binding + Consumer = persistence"], 11, MUTED)
add_footer(slide, 1)
add_notes(slide, "Mở đầu: deck này chỉ gồm 2 phần — PoC chạy thật và detector core engine. Số liệu lấy từ repo hiện tại: 40 scenario, 14 rule, 56 test.")

# --------------------------------------------------------------------------- #
# 02 - PoC section divider
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_text(slide, 0.65, 1.1, 2.0, 1.5, ["01"], 72, ORANGE, True)
add_text(slide, 2.35, 1.35, 9.9, 1.1, ["PoC: chứng minh persistence", "bằng execution thật"], 34, TEXT, True, line_spacing=0.95)
add_text(slide, 2.35, 3.05, 9.5, 1.0, ["5 biến thể, VM snapshot, marker-only, auto-cleanup.", "Không network, không credential, không payload thứ hai."], 13, MUTED, line_spacing=1.1)
for i, label in enumerate(("V1-V5", "VM guard", "marker-only", "cleanup + rollback")):
    add_chip(slide, 2.35 + i * 2.1, 4.6, 1.9, label, ORANGE if i == 0 else CYAN)
add_text(slide, 2.35, 5.35, 9.7, 1.1, ["Mục tiêu: có bằng chứng đủ để trả lời", "“object có còn sống sau reboot không?”"], 15, TEXT, True, line_spacing=1.05)
add_footer(slide, 2)
add_notes(slide, "Phần 1 chỉ nói PoC. Không trộn detector/dataset. Nhấn mạnh bằng chứng thật, không dry-run.")

# --------------------------------------------------------------------------- #
# 03 - three objects
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "POC • CƠ CHẾ")
add_title(slide, "Một subscription là một bộ ba object", "Filter quyết định khi nào; Consumer quyết định chạy gì; Binding nối hai object.")
objects = [
    ("__EventFilter", "KHI NÀO", "WQL query + EventNamespace\nVí dụ: __TimerEvent\nWHERE TimerID = '...'", CYAN),
    ("__FilterToConsumerBinding", "NỐI", "Trỏ Filter → Consumer\nThiếu binding = dangling\nKhông thực thi được.", ORANGE),
    ("__EventConsumer", "CHẠY GÌ", "CommandLineEventConsumer\nActiveScriptEventConsumer\nLogFile / SMTP / NTEventLog", CYAN),
]
for i, (name, tag, body, color) in enumerate(objects):
    x = 0.7 + i * 4.15
    add_box(slide, x, 2.0, 3.7, 2.05, fill=PANEL, border=color)
    add_text(slide, x + 0.2, 2.15, 3.3, 0.25, [tag], 8.5, color, True)
    add_text(slide, x + 0.2, 2.42, 3.3, 0.42, [name], 12, TEXT, True)
    add_text(slide, x + 0.2, 2.92, 3.3, 1.0, body.split("\n"), 10.5, MUTED, line_spacing=1.05)
    if i < 2:
        add_arrow(slide, x + 3.76, 2.9, 0.3, 0.18, color)
add_box(slide, 0.7, 4.45, 11.95, 1.15, fill=PANEL2, border=BORDER)
add_text(slide, 0.9, 4.62, 3.3, 0.3, ["CIM Repository"], 12, ORANGE, True)
add_text(slide, 0.9, 4.92, 3.4, 0.4, ["OBJECTS.DATA - sống qua reboot"], 10, MUTED)
add_arrow(slide, 4.3, 4.87, 0.35, 0.2, ORANGE)
add_text(slide, 4.8, 4.62, 3.2, 0.3, ["Winmgmt"], 12, CYAN, True)
add_text(slide, 4.8, 4.92, 3.4, 0.4, ["theo dõi event, khớp filter"], 10, MUTED)
add_arrow(slide, 8.1, 4.87, 0.35, 0.2, CYAN)
add_text(slide, 8.6, 4.62, 3.2, 0.3, ["WmiPrvSE.exe"], 12, TEXT, True)
add_text(slide, 8.6, 4.92, 3.6, 0.4, ["chạy consumer, sinh process/script"], 10, MUTED)
add_text(slide, 0.7, 5.9, 12.0, 0.6, ["Điểm mấu chốt: attacker không cần giữ process sống. WMI service giữ subscription và tự kích hoạt lại sau reboot."], 13, TEXT, True)
add_footer(slide, 3)
add_notes(slide, "Ba object: filter, binding, consumer. Binding là điểm hay bị bỏ sót khi triage. Nếu thiếu binding, object mồ côi, không thực thi.")

# --------------------------------------------------------------------------- #
# 04 - variants
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "POC • BIẾN THỂ")
add_title(slide, "Cùng một marker, 5 cách kích hoạt", "Mỗi variant thay đổi trigger hoặc consumer; payload vẫn chỉ là text marker.")
rows = [
    ["Variant", "Trigger", "Consumer / payload", "Bằng chứng", "Điểm"],
    ["V1", "Timer 15 s", "CommandLine · cmd /c echo marker", "Live VM + reboot", "70 render\n60 live"],
    ["V2", "Process notepad.exe", "CommandLine · tên masquerade", "Dry-run render", "100"],
    ["V3", "Process notepad.exe", "PowerShell -EncodedCommand", "Dry-run render", "100"],
    ["V4", "Timer 300 s + root\\NT230Lab", "CommandLine · copy marker", "Dry-run render", "91"],
    ["V5", "Process notepad.exe", "ActiveScript · VBScript", "Dry-run render", "95"],
]
add_table(slide, 0.65, 1.85, 12.0, 4.25, rows, [0.9, 2.8, 4.85, 2.0, 1.45], font_size=10.5)
add_text(slide, 0.65, 6.2, 12.0, 0.55, ["V1 là bằng chứng live; V2-V5 là dry-run render. V2: notepad là trigger, consumer mới là cmd; dataset có thêm V6-V24 (low-noise, MOF, allow-list clone, registry WQL)."], 10.2, MUTED)
add_text(slide, 0.65, 6.65, 12.0, 0.3, ["Không variant nào có network thật, credential hay payload thứ hai."], 10.5, GREEN, True)
add_footer(slide, 4)
add_notes(slide, "Bảng variant: V1 timer, V2 process, V3 encoded, V4 namespace/delay, V5 ActiveScript. V1 live; còn lại render. Điểm lấy từ detector hiện tại.")

# --------------------------------------------------------------------------- #
# 05 - V1 flow
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "POC • LUỒNG THỰC THI")
add_title(slide, "V1: timer 15 giây, marker sau ~23 giây", "EventNamespace = root\\default là điều kiện sống còn của __TimerEvent.")
steps = [
    ("0 s", "Tạo timer + filter\n+ consumer + binding", CYAN),
    ("15 s", "Timer fire\n__TimerEvent", ORANGE),
    ("~23 s", "WmiPrvSE chạy\ncmd /c echo", GREEN),
    ("collect", "Repository + 5861\n+ marker", CYAN),
    ("cleanup", "removed=4\nrollback", RED),
]
for i, (t, body, color) in enumerate(steps):
    x = 0.7 + i * 2.42
    add_text(slide, x, 1.95, 1.1, 0.28, [t], 11, color, True)
    add_box(slide, x, 2.3, 1.95, 1.15, fill=PANEL, border=color)
    add_text(slide, x + 0.14, 2.43, 1.67, 0.9, body.split("\n"), 10.5, TEXT, True, line_spacing=1.0)
    if i < 4:
        add_arrow(slide, x + 2.0, 2.75, 0.3, 0.18, DIM)
add_box(slide, 0.7, 3.85, 7.1, 2.35, fill=PANEL2, border=BORDER)
add_text(slide, 0.9, 4.02, 6.7, 0.3, ["Process tree"], 13, ORANGE, True)
add_box(slide, 0.95, 4.45, 2.4, 0.55, fill=PANEL, border=CYAN)
add_text(slide, 0.95, 4.53, 2.4, 0.35, ["__IntervalTimerInstruction"], 8.5, CYAN, True, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
add_arrow(slide, 3.42, 4.63, 0.28, 0.16, DIM)
add_box(slide, 3.8, 4.45, 1.75, 0.55, fill=PANEL, border=ORANGE)
add_text(slide, 3.8, 4.53, 1.75, 0.35, ["WmiPrvSE.exe"], 9, ORANGE, True, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
add_arrow(slide, 5.62, 4.63, 0.28, 0.16, DIM)
add_box(slide, 6.0, 4.45, 1.5, 0.55, fill=PANEL, border=GREEN)
add_text(slide, 6.0, 4.53, 1.5, 0.35, ["cmd.exe /c echo"], 8.5, GREEN, True, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
add_text(slide, 0.95, 5.3, 6.5, 0.7, ["Filter nằm trong root\\subscription, nhưng event được phục vụ từ root\\default. Đặt sai namespace = filter tạo được nhưng không bao giờ fire."], 10.5, MUTED, line_spacing=1.05)
add_card(slide, 8.05, 3.85, 4.55, 2.35, "Evidence pack", ["reports/vm-live/out/marker.txt", "reports/vm-live/out/poc-v1.json", "reports/vm-live/out/repository.json", "reports/vm-live/out/wmi_activity.jsonl"], tag="LIVE V1", accent=GREEN, body_size=10.5)
add_text(slide, 8.2, 6.0, 4.2, 0.3, ["Detector: MALICIOUS 60/100"], 11, ORANGE, True)
add_footer(slide, 5)
add_notes(slide, "V1 flow. Nhấn mạnh timer event namespace root\\default và marker sau ~23 giây. Nếu chỉ quay object lúc tạo, chưa đủ.")

# --------------------------------------------------------------------------- #
# 06 - evidence / reboot
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "POC • BẰNG CHỨNG")
add_title(slide, "Bằng chứng phải qua được reboot", "Object lúc tạo chỉ là giả thuyết; reboot mới chứng minh persistence.")
checks = [
    ("Marker", "NT230-D12-MARKER\nnội dung text"),
    ("3 object", "1 filter · 1 consumer\n1 binding"),
    ("5861", "definition filter+consumer\ntrong event log"),
    ("Collector", "repository.json\nfilters=1 consumers=1"),
    ("Cleanup", "removed=4\nkiểm tra rỗng"),
    ("Reboot", "object 1/1/1\nmarker tạo lại"),
]
for i, (title, body) in enumerate(checks):
    col, row = i % 3, i // 3
    x = 0.7 + col * 3.95
    y = 1.9 + row * 1.55
    add_card(slide, x, y, 3.7, 1.35, title, body, tag="EVIDENCE", accent=GREEN if i in (4, 5) else CYAN, title_size=13, body_size=10)
add_box(slide, 0.7, 5.0, 7.55, 1.55, fill=PANEL2, border=ORANGE)
add_text(slide, 0.9, 5.15, 7.2, 0.3, ["Reboot run - 2026-11-18"], 12, ORANGE, True)
add_text(slide, 0.9, 5.48, 7.2, 0.9, ["LastBootUpTime = 14:11:14Z", "marker_created = 14:12:15Z  →  object sống qua reboot"], 11, TEXT, line_spacing=1.15)
add_card(slide, 8.5, 5.0, 4.1, 1.55, "Detector", ["MALICIOUS 60/100", "R01 + R04 + R05 + R09"], tag="REAL VM", accent=ORANGE, title_size=13, body_size=10.5)
add_footer(slide, 6)
add_notes(slide, "Bằng chứng gồm marker, 3 object, 5861, collector, cleanup, reboot. Reboot marker được tạo lại sau boot; đây là điểm quan trọng nhất.")

# --------------------------------------------------------------------------- #
# 07 - safety
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "POC • AN TOÀN")
add_title(slide, "PoC chỉ chạy trong VM có snapshot", "Guard + prefix + cleanup + rollback: bốn lớp kiểm soát.")
cards = [
    ("VM guard", "Kiểm tra hypervisor trước khi tạo object. Host vật lý bị từ chối.", CYAN),
    ("Scope", "Chỉ object prefix NT230_D12_. Không đụng built-in hay object khác.", ORANGE),
    ("Auto cleanup", "Xóa filter, consumer, binding, timer; kiểm tra rỗng sau khi xóa.", GREEN),
    ("Rollback", "Restore snapshot clean-baseline; discardstate; poweroff.", RED),
]
for i, (title, body, color) in enumerate(cards):
    col, row = i % 2, i // 2
    x = 0.7 + col * 6.05
    y = 1.9 + row * 2.0
    add_card(slide, x, y, 5.8, 1.75, title, body, tag="CONTROL", accent=color, title_size=15, body_size=11)
add_box(slide, 0.7, 6.0, 11.95, 0.65, fill=ORANGE_DARK, border=ORANGE)
add_text(slide, 0.9, 6.12, 11.5, 0.35, ["Không chạy -Force trên laptop vật lý. Payload chỉ ghi marker text; không network, không credential."], 11, TEXT, True)
add_footer(slide, 7)
add_notes(slide, "An toàn là một phần của rubric. Nêu 4 lớp: guard, prefix, cleanup, rollback. Không chạy -Force trên host vật lý.")

# --------------------------------------------------------------------------- #
# 08 - detector section divider
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_text(slide, 0.65, 1.1, 2.0, 1.5, ["02"], 72, CYAN, True)
add_text(slide, 2.35, 1.35, 10.0, 1.1, ["Detector core engine:", "từ telemetry đến verdict"], 34, TEXT, True, line_spacing=0.95)
add_text(slide, 2.35, 3.05, 9.8, 1.0, ["Parser → Rules → Scoring → Output.", "Mỗi quyết định đều có evidence: rule, weight, detail."], 13, MUTED, line_spacing=1.1)
for i, label in enumerate(("14 rule", "6 lớp", "allow-list", "critical override")):
    add_chip(slide, 2.35 + i * 2.35, 4.6, 2.15, label, CYAN if i < 2 else ORANGE)
add_text(slide, 2.35, 5.35, 9.7, 0.8, ["“Không phải hộp đen: analyst đọc được vì sao bị chấm điểm.”"], 15, TEXT, True)
add_footer(slide, 8)
add_notes(slide, "Phần 2: detector core engine. Pipeline 4 bước, 14 rule, 6 lớp, allow-list và critical override.")

# --------------------------------------------------------------------------- #
# 09 - pipeline
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "DETECTOR • KIẾN TRÚC")
add_title(slide, "Một pipeline, ba nguồn dữ liệu", "Detector không import PoC; chỉ đọc schema telemetry.")
inputs = ["repository.json", "wmi_activity.jsonl", "process_events.jsonl"]
for i, name in enumerate(inputs):
    add_chip(slide, 0.7 + i * 2.25, 1.85, 2.05, name, MUTED)
pipeline = [
    ("parser.py", "Parse", "Join filter → consumer → binding\nParse 5861, load scenario", CYAN),
    ("rules.py", "Rules", "R01-R14 → Evidence\nrule, weight, detail", ORANGE),
    ("scoring.py", "Score", "Allow-list + tổng điểm\ncritical override", CYAN),
    ("cli.py", "Output", "alerts.json / CSV\nJSON / CLI", GREEN),
]
for i, (file, name, body, color) in enumerate(pipeline):
    x = 0.7 + i * 3.1
    add_box(slide, x, 2.55, 2.8, 2.1, fill=PANEL, border=color)
    add_text(slide, x + 0.18, 2.7, 2.45, 0.25, [file], 9, color, True)
    add_text(slide, x + 0.18, 2.98, 2.45, 0.35, [name], 16, TEXT, True)
    add_text(slide, x + 0.18, 3.45, 2.45, 0.95, body.split("\n"), 10.5, MUTED, line_spacing=1.05)
    if i < 3:
        add_arrow(slide, x + 2.86, 3.4, 0.22, 0.18, DIM)
add_box(slide, 0.7, 5.0, 11.95, 1.2, fill=PANEL2, border=BORDER)
add_text(slide, 0.9, 5.15, 11.5, 0.35, ["Ví dụ CLI"], 10, ORANGE, True)
add_text(slide, 0.9, 5.45, 11.5, 0.5, ["python3 -m detector.cli scan --scenario data/scenarios/M8_allowlist_clone"], 12, TEXT, font=MONO)
add_text(slide, 0.9, 5.78, 11.5, 0.3, ["→ MALICIOUS 100/100 · evidence R01/R06/R07/R10/R05/R08/R09/R13"], 10.5, GREEN, True)
add_footer(slide, 9)
add_notes(slide, "Pipeline: parser, rules, scoring, output. Inputs 3 file. Detector không import PoC. CLI là lớp mỏng.")

# --------------------------------------------------------------------------- #
# 10 - six layers
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "DETECTOR • TÍN HIỆU")
add_title(slide, "6 lớp tín hiệu, một quyết định", "Static + content + WQL + identity + telemetry + behaviour.")
layers = [
    ("1 · Repository", "Filter, consumer, binding, namespace, CreatorSID, orphan", CYAN),
    ("2 · Consumer content", "CommandLine, ScriptText, ScriptFilePath, LogFilePath", ORANGE),
    ("3 · WQL", "Instance creation/modification/deletion, registry, process trace, WITHIN", CYAN),
    ("4 · Identity", "CreatorSID, activation user, non-SYSTEM principal, masquerade", ORANGE),
    ("5 · Event log", "5861 / 5859 / 5860, activation context, missing telemetry", GREEN),
    ("6 · Behaviour", "WmiPrvSE child process, Sysmon-style command line", RED),
]
for i, (title, body, color) in enumerate(layers):
    col, row = i % 3, i // 3
    x = 0.7 + col * 4.0
    y = 1.9 + row * 2.15
    add_card(slide, x, y, 3.7, 1.9, title, body, tag="LAYER", accent=color, title_size=14, body_size=10.5)
add_text(slide, 0.7, 6.35, 12.0, 0.4, ["R01-R14 map vào các lớp này; mỗi evidence ghi rõ rule và lý do."], 11, MUTED)
add_footer(slide, 10)
add_notes(slide, "Sáu lớp tín hiệu. Điểm mạnh: không chỉ đọc repository mà còn nội dung, WQL, identity, event log, behaviour.")

# --------------------------------------------------------------------------- #
# 11 - rule table
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "DETECTOR • RULE")
add_title(slide, "14 rule, mỗi rule trả về evidence", "Weight cộng dồn; ★ = critical khi gặp consumer thực thi / WmiPrvSE child.")
left = [
    ["Rule", "W", "Tín hiệu"],
    ["R01", "25/8/10/5", "Consumer class"],
    ["R02 ★", "25", "Encoded payload"],
    ["R03 ★", "30", "Network retrieval"],
    ["R04", "15", "LOLBin / cmd"],
    ["R05", "10", "User-writable path"],
    ["R06", "15", "Scripting host"],
    ["R07", "15", "Sensitive WQL"],
]
right = [
    ["Rule", "W", "Tín hiệu"],
    ["R08", "10/6", "WITHIN polling"],
    ["R09", "10", "Non-SYSTEM creator"],
    ["R10", "15", "Name masquerade"],
    ["R11", "6+6", "Custom namespace"],
    ["R12", "10/5", "Binding integrity"],
    ["R13", "10/4", "Activation context"],
    ["R14 ★", "20", "WmiPrvSE child"],
]
add_table(slide, 0.65, 1.85, 5.85, 4.45, left, [0.8, 0.8, 4.0], font_size=10.5)
add_table(slide, 6.75, 1.85, 5.85, 4.45, right, [0.8, 0.8, 4.0], font_size=10.5)
add_text(slide, 0.65, 6.45, 12.0, 0.45, ["R01/R02/R04/R05/R06/R07/R09/R10 là các rule hay xuất hiện trong dataset; R11-R14 bắt namespace, binding, telemetry và behaviour."], 10.5, MUTED)
add_footer(slide, 11)
add_notes(slide, "14 rule. Đọc nhanh các rule chính: R01 consumer class, R02 encoded, R03 network, R04 LOLBin, R07 WQL, R09 identity, R14 child. Critical ở R02/R03/R14.")

# --------------------------------------------------------------------------- #
# 12 - scoring / critical override
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "DETECTOR • QUYẾT ĐỊNH")
add_title(slide, "Điểm chỉ để triage; critical thì block", "Additive score + allow-list + policy override.")
add_box(slide, 0.7, 1.85, 5.7, 3.25, fill=PANEL, border=BORDER)
add_text(slide, 0.9, 2.0, 5.3, 0.3, ["SCORING"], 9, CYAN, True)
add_text(slide, 0.9, 2.32, 5.3, 0.4, ["score = min(100, Σ weight)"], 17, TEXT, True, font=MONO)
add_text(slide, 0.9, 2.95, 5.3, 1.9, ["≥ 60  →  malicious", "40-59  →  suspicious", "< 40  →  benign", "", "Allow-list khớp exact: filter name/namespace, consumer class/namespace, query, event namespace, CreatorSID."], 11.5, MUTED, line_spacing=1.15)
add_box(slide, 6.7, 1.85, 5.95, 3.25, fill=ORANGE_DARK, border=ORANGE)
add_text(slide, 6.9, 2.0, 5.5, 0.3, ["CRITICAL OVERRIDE"], 9, ORANGE, True)
add_text(slide, 6.9, 2.32, 5.5, 0.4, ["score = 100 · blocked = true"], 17, TEXT, True, font=MONO)
add_text(slide, 6.9, 2.95, 5.5, 1.9, ["R02/R03/R14 trong consumer thực thi hoặc WmiPrvSE child", "→ policy = critical-override", "→ allow-list không được che", "→ tín hiệu cho EDR/SOAR, không tự kill process"], 11.5, TEXT, line_spacing=1.15)
add_box(slide, 0.7, 5.35, 11.95, 1.25, fill=PANEL2, border=BORDER)
add_text(slide, 0.9, 5.5, 11.5, 0.3, ["Ví dụ: powershell -e trong CommandLineEventConsumer"], 10, ORANGE, True)
add_text(slide, 0.9, 5.8, 11.5, 0.55, ["[malicious] [BLOCKED] 100  policy=critical-override   ·   cùng chuỗi trong LogFileEventConsumer.Text thì không critical vì không thực thi"], 11, TEXT, font=MONO)
add_footer(slide, 12)
add_notes(slide, "Điểm để triage; critical override để không pha loãng tín hiệu mạnh. Chỉ áp dụng trong consumer thực thi / WmiPrvSE child; text trong LogFile không critical. Detector offline không kill process.")

# --------------------------------------------------------------------------- #
# 13 - trace B6/M8/M21
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "DETECTOR • TRACE")
add_title(slide, "Ba ví dụ, ba mức quyết định", "B6 hard negative · M8 allow-list clone · M21 critical override.")
trace = [
    ("B6", "39", "BENIGN", GREEN, ["R07 +15", "R05 +10", "R01 +8", "R11 +6"], "Hard negative sát ngưỡng; hạ 40→35 sẽ FP."),
    ("M8", "100", "MALICIOUS", ORANGE, ["R01 +25", "R06 +15", "R07 +15", "R10 +15", "R05/R08/R09/R13"], "Tên built-in nhưng khác class/query; allow-list không khớp."),
    ("M21", "100", "BLOCKED", RED, ["R01 +25", "R03 +30 ★", "R09 +10", "R13 +10"], "Raw 75 → critical override 100; msiexec URL."),
]
for i, (sid, score, verdict, color, rules, note) in enumerate(trace):
    x = 0.7 + i * 4.0
    add_box(slide, x, 1.85, 3.7, 4.65, fill=PANEL, border=color)
    add_text(slide, x + 0.2, 2.0, 3.1, 0.3, [sid], 11, color, True)
    add_text(slide, x + 0.2, 2.32, 3.1, 0.65, [score], 34, TEXT, True)
    add_text(slide, x + 0.2, 2.95, 3.1, 0.3, [verdict], 10, color, True)
    add_bar(slide, x + 0.2, 3.38, 3.25, 0.14, int(score), color)
    add_text(slide, x + 0.2, 3.65, 3.3, 1.35, rules, 10.5, MUTED, line_spacing=1.15)
    add_text(slide, x + 0.2, 5.2, 3.3, 0.95, [note], 9.5, TEXT, line_spacing=1.05)
add_text(slide, 0.7, 6.65, 12.0, 0.3, ["Score hiển thị = min(100, tổng weight); M8 tổng thô 110, M21 tổng thô 75 nhưng bị critical override."], 10, MUTED)
add_footer(slide, 13)
add_notes(slide, "Ba ví dụ: B6 39 benign hard negative; M8 100 malicious allow-list clone; M21 100 blocked do R03 critical. Nhấn mạnh critical không phải cộng điểm.")

# --------------------------------------------------------------------------- #
# 14 - metrics / validation
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "DETECTOR • ĐÁNH GIÁ")
add_title(slide, "40 scenario: strict 0.958 recall, triage 1.000", "16 benign · 24 malicious · 24 variant.")
rows = [
    ["Operating point", "TP", "FP", "TN", "FN", "P", "R", "F1", "FPR"],
    ["Strict ≥ 60", "23", "0", "16", "1", "1.000", "0.958", "0.979", "0.000"],
    ["Triage ≥ 40", "24", "0", "16", "0", "1.000", "1.000", "1.000", "0.000"],
]
add_table(slide, 0.65, 1.85, 7.2, 1.35, rows, [1.75, 0.55, 0.55, 0.65, 0.55, 0.7, 0.7, 0.7, 0.75], font_size=9.5)
add_text(slide, 0.65, 3.3, 7.2, 0.3, ["Validation bổ sung"], 12, ORANGE, True)
val = [
    ("Bootstrap", "strict recall 0.857-1.000", CYAN),
    ("Ablation", "R01/R04 đóng góp lớn nhất", ORANGE),
    ("Perturbation", "rename .917 · sid FPR .8125", GREEN),
    ("External", "VM + host: TP=7 FP=0 TN=1", RED),
]
for i, (title, body, color) in enumerate(val):
    col, row = i % 2, i // 2
    x = 0.65 + col * 3.65
    y = 3.65 + row * 1.2
    add_card(slide, x, y, 3.45, 1.0, title, body, tag="CHECK", accent=color, title_size=11, body_size=9.5)
add_box(slide, 8.15, 1.85, 4.5, 4.85, fill=PANEL2, border=BORDER)
add_text(slide, 8.35, 2.0, 4.1, 0.3, ["Score band"], 11, ORANGE, True)
band = [("B6 39", 39, GREEN), ("M6 50", 50, ORANGE), ("M4 71", 71, ORANGE), ("M9 85", 85, ORANGE), ("M8/M21 100", 100, RED)]
for i, (label, score, color) in enumerate(band):
    y = 2.45 + i * 0.72
    add_text(slide, 8.35, y, 0.9, 0.25, [label], 9, color, True)
    add_bar(slide, 9.25, y + 0.04, 2.4, 0.12, score, color)
add_text(slide, 8.35, 6.1, 4.1, 0.4, ["M6 là FN duy nhất ở strict; triage bắt 24/24."], 9.5, MUTED)
add_text(slide, 0.65, 6.35, 7.2, 0.35, ["B4/B6/B14/B15 là hard negative; hạ ngưỡng 35 → 4 FP."], 9.5, MUTED)
add_footer(slide, 14)
add_notes(slide, "Metrics: strict 23/0/16/1, triage 24/0/16/0. Bootstrap, ablation, perturbation, external. M6 là FN strict duy nhất. B6/B14/B15 hard negative.")

# --------------------------------------------------------------------------- #
# 15 - CLI / closing
# --------------------------------------------------------------------------- #
slide = prs.slides.add_slide(prs.slide_layouts[6])
add_bg(slide)
add_kicker(slide, "DETECTOR • VẬN HÀNH")
add_title(slide, "Chạy, kiểm tra, tái lập", "Một pipeline deterministic; report không drift.")
add_box(slide, 0.7, 1.85, 7.4, 3.6, fill=PANEL2, border=BORDER)
add_text(slide, 0.9, 2.0, 7.0, 0.3, ["CLI"], 9, ORANGE, True)
code = [
    "$ python3 -m detector.cli scan \\",
    "    --scenario data/scenarios/M8_allowlist_clone",
    "",
    "$ python3 -m evaluation.evaluate",
    "$ ./scripts/run_all.sh",
    "$ python3 scripts/update_checksums.py --check",
    "$ git status --short   # rỗng",
]
add_text(slide, 0.9, 2.35, 7.0, 2.9, code, 11, TEXT, font=MONO, line_spacing=1.1)
stats = [("40", "scenario"), ("14", "rule"), ("56", "test"), ("82", "checksum")]
for i, (num, label) in enumerate(stats):
    y = 1.85 + i * 1.0
    add_box(slide, 8.45, y, 4.2, 0.82, fill=PANEL, border=BORDER)
    add_text(slide, 8.65, y + 0.08, 1.2, 0.6, [num], 22, ORANGE if i == 2 else CYAN, True)
    add_text(slide, 9.9, y + 0.22, 2.5, 0.3, [label], 11, MUTED, True)
add_box(slide, 0.7, 5.95, 11.95, 0.75, fill=PANEL, border=ORANGE)
add_text(slide, 0.9, 6.06, 11.5, 0.25, ["Kết luận"], 9, ORANGE, True)
add_text(slide, 0.9, 6.3, 11.5, 0.3, ["PoC chứng minh persistence; detector giải thích, chấm điểm và tái lập được kết quả."], 12.5, TEXT, True)
add_footer(slide, 15)
add_notes(slide, "Kết: 40 scenario, 14 rule, 56 test, 82 checksum. run_all tái lập, git status rỗng. Kết luận: PoC chứng minh persistence; detector giải thích và đo được.")

OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print(f"saved {OUT} ({len(prs.slides)} slides)")
