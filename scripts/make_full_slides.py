"""Build the complete D12 slide deck (21 slides).

Run from the repo root:
    python3 scripts/make_full_slides.py
Output:
    reports/slides/D12-WMI-Persistence-Full.pptx
"""

from __future__ import annotations

import sys
from pathlib import Path

from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

sys.path.insert(0, str(Path(__file__).resolve().parent))

from slide_style import (
    BG, BORDER, CYAN, DIM, GREEN, MUTED, ORANGE, ORANGE_DARK, PANEL, PANEL2,
    RED, TEXT, add_arrow, add_bar, add_box, add_card, add_chip, add_footer,
    add_kicker, add_notes, add_slide, add_table, add_text, add_title, new_deck,
)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "reports" / "slides" / "D12-WMI-Persistence-Full.pptx"

prs = new_deck()

# --------------------------------------------------------------------------- #
# 01 - title
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "NT230 • DEV TRACK • D12")
add_text(slide, 0.65, 1.1, 9.0, 1.9, ["Phát hiện Persistence", "qua WMI Event Subscription"], 40, TEXT, True, line_spacing=0.92)
add_text(slide, 0.65, 3.3, 9.0, 0.5, ["T1546.003 - Event Triggered Execution: WMI Event Subscription"], 16, ORANGE, True)
add_text(slide, 0.65, 3.85, 8.8, 0.7, ["Hiểu cách mã độc dùng WMI để tự kích hoạt lại sau reboot — và cách nhận diện."], 12.5, MUTED)
# agenda
add_text(slide, 9.65, 1.15, 3.0, 0.25, ["NỘI DUNG"], 8.5, DIM, True)
for i, (num, label, color) in enumerate(
    (("01", "Cơ chế", CYAN), ("02", "PoC", ORANGE), ("03", "Detector", CYAN), ("04", "Đánh giá", GREEN))
):
    add_text(slide, 9.65, 1.5 + i * 0.42, 0.45, 0.3, [num], 11, color, True)
    add_text(slide, 10.1, 1.5 + i * 0.42, 2.7, 0.3, [label], 11, TEXT, True)
# quick stats
for i, (label, color) in enumerate((("40 scenario", CYAN), ("14 rule", ORANGE), ("56 test", GREEN))):
    add_chip(slide, 0.65 + i * 1.65, 5.0, 1.45, label, color)
# object chain
for i, (name, color) in enumerate((("__EventFilter", CYAN), ("Binding", ORANGE), ("__EventConsumer", CYAN))):
    x = 8.1 + i * 1.55
    add_box(slide, x, 6.25, 1.35, 0.42, fill=PANEL, border=color)
    add_text(slide, x, 6.31, 1.35, 0.3, [name], 8, color, True, align=PP_ALIGN.CENTER)
    if i < 2:
        add_arrow(slide, x + 1.38, 6.37, 0.15, 0.14, color)
add_text(slide, 0.65, 6.05, 4.2, 0.25, ["NHÓM THỰC HIỆN"], 8.5, DIM, True)
add_text(slide, 0.65, 6.28, 4.4, 0.3, ["Nhan_laptop · LVy-H · Sup3rshy"], 10.5, TEXT, True)
add_footer(slide, 1)
add_notes(slide, "Mở đầu: toàn bộ deck gồm 4 phần — cơ chế, PoC, detector, đánh giá. Số liệu lấy từ repo hiện tại: 40 scenario, 14 rule, 56 test.")

# --------------------------------------------------------------------------- #
# 02 - why WMI
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "01 • BỐI CẢNH")
add_title(slide, "Vì sao kẻ tấn công chọn WMI?", "Sau khi xâm nhập, malware cần duy trì quyền truy cập qua reboot.")
add_text(slide, 0.65, 1.95, 4.2, 2.4, [
    "WMI là công cụ quản trị chính thống của Microsoft: quản lý máy cục bộ, từ xa, dịch vụ, registry, tiến trình.",
    "", "Vì là “đồ nghề có sẵn” của Windows, WMI ít bị nghi ngờ hơn một binary lạ.",
], 11.5, MUTED, line_spacing=1.12)
cards = [
    ("Reconnaissance", "Trinh sát hệ thống: phần cứng, user, mạng, AV.", CYAN),
    ("AV & VM Detection", "Kiểm tra môi trường, phát hiện sandbox/VM.", CYAN),
    ("Execution & Lateral", "Chạy lệnh từ xa, di chuyển ngang trong mạng.", CYAN),
    ("Persistence", "Đăng ký subscription để tự chạy lại sau reboot.", ORANGE),
]
for i, (title, body, color) in enumerate(cards):
    col, row = i % 2, i // 2
    x = 5.15 + col * 3.85
    y = 1.85 + row * 1.9
    add_card(slide, x, y, 3.65, 1.65, title, body, tag="WMI", accent=color, border=color if color == ORANGE else BORDER, title_size=13, body_size=10)
add_box(slide, 0.65, 4.85, 4.2, 1.55, fill=PANEL2, border=BORDER)
add_text(slide, 0.85, 5.0, 3.8, 0.25, ["LIVING OFF THE LAND"], 8.5, CYAN, True)
add_text(slide, 0.85, 5.32, 3.8, 0.9, ["Hợp pháp, tích hợp sâu vào OS → kênh giao tiếp và thực thi khó bị chặn."], 10.5, MUTED, line_spacing=1.1)
add_text(slide, 5.15, 5.55, 7.0, 0.7, ["Trong đề tài, nhánh Persistence là trọng tâm: filter + consumer + binding nằm trong CIM Repository."], 12, TEXT, True, line_spacing=1.1)
add_footer(slide, 2)
add_notes(slide, "WMI là công cụ hợp pháp bị lạm dụng. Bốn nhóm use case: recon, né AV/VM, execution/lateral, persistence. Đề tài tập trung persistence.")

# --------------------------------------------------------------------------- #
# 03 - WMI in attack chain
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "01 • CHUỖI TẤN CÔNG")
add_title(slide, "WMI nằm ở đâu trong chuỗi?", "Một công cụ duy nhất phục vụ gần như mọi giai đoạn.")
add_box(slide, 0.8, 3.3, 2.0, 1.15, fill=PANEL, border=BORDER)
add_text(slide, 0.8, 3.48, 2.0, 0.3, ["Initial Access"], 12, TEXT, True, align=PP_ALIGN.CENTER)
add_text(slide, 0.8, 3.8, 2.0, 0.3, ["xâm nhập ban đầu"], 9.5, MUTED, align=PP_ALIGN.CENTER)
add_arrow(slide, 2.86, 3.75, 0.3, 0.2, DIM)
add_box(slide, 3.25, 3.15, 2.3, 1.45, fill=ORANGE_DARK, border=ORANGE)
add_text(slide, 3.25, 3.35, 2.3, 0.3, ["WMI"], 16, ORANGE, True, align=PP_ALIGN.CENTER)
add_text(slide, 3.25, 3.72, 2.3, 0.3, ["Living off the Land"], 9.5, TEXT, align=PP_ALIGN.CENTER)
add_arrow(slide, 5.6, 3.75, 0.35, 0.2, ORANGE)
add_box(slide, 6.15, 1.8, 6.2, 4.3, fill=PANEL2, border=BORDER)
branches = [
    ("Trinh sát & phát hiện AV/VM", "Win32_OperatingSystem, AntiVirusProduct", CYAN),
    ("Thực thi mã & di chuyển ngang", "Win32_Process.Create, DCOM/WinRM", CYAN),
    ("Duy trì quyền truy cập", "WMI Event Subscription — trọng tâm", ORANGE),
    ("Lưu trữ & đánh cắp dữ liệu", "CIM Repository, provider", CYAN),
]
for i, (title, body, color) in enumerate(branches):
    y = 2.0 + i * 0.98
    if color == ORANGE:
        add_box(slide, 6.35, y, 5.8, 0.82, fill=ORANGE_DARK, border=ORANGE)
    else:
        add_box(slide, 6.35, y, 5.8, 0.82, fill=PANEL, border=BORDER)
    add_text(slide, 6.55, y + 0.12, 5.4, 0.28, [title], 11.5, color, True)
    add_text(slide, 6.55, y + 0.43, 5.4, 0.25, [body], 9.5, MUTED)
add_text(slide, 0.8, 5.7, 5.0, 0.8, ["Cùng một công cụ, nhưng mỗi nhánh để lại telemetry khác nhau."], 11.5, TEXT, True, line_spacing=1.1)
add_footer(slide, 3)
add_notes(slide, "WMI xuất hiện ở recon, execution, lateral movement, persistence. Nhánh persistence là trọng tâm của D12.")

# --------------------------------------------------------------------------- #
# 04 - architecture
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "02 • KIẾN TRÚC")
add_title(slide, "WMI: WBEM + CIM, một đường ống quản trị", "Client không nói chuyện trực tiếp với tài nguyên; nó đi qua WMI service và provider.")
add_card(slide, 0.65, 1.9, 3.0, 1.2, "WBEM", "Web-Based Enterprise Management: kiến trúc/giao thức quản lý.", tag="CHUẨN", accent=CYAN, title_size=14, body_size=9.5)
add_card(slide, 0.65, 3.3, 3.0, 1.2, "CIM", "Common Information Model: mô hình dữ liệu thống nhất cho tài nguyên.", tag="CHUẨN", accent=CYAN, title_size=14, body_size=9.5)
# diagram
add_box(slide, 4.0, 1.9, 3.3, 1.0, fill=PANEL, border=CYAN)
add_text(slide, 4.0, 2.02, 3.3, 0.3, ["CLIENTS"], 8.5, CYAN, True, align=PP_ALIGN.CENTER)
add_text(slide, 4.0, 2.3, 3.3, 0.35, ["PowerShell · WMIC · CIM · VBScript"], 9.5, TEXT, align=PP_ALIGN.CENTER)
add_arrow(slide, 5.45, 2.98, 0.2, 0.2, DIM)
add_box(slide, 4.0, 3.25, 3.3, 1.25, fill=PANEL, border=ORANGE)
add_text(slide, 4.0, 3.38, 3.3, 0.3, ["WINMGMT"], 8.5, ORANGE, True, align=PP_ALIGN.CENTER)
add_text(slide, 4.0, 3.68, 3.3, 0.6, ["WQL query engine", "Event subsystem (Filter/Binding)"], 9.5, TEXT, align=PP_ALIGN.CENTER, line_spacing=1.05)
add_arrow(slide, 5.45, 4.55, 0.2, 0.2, DIM)
add_box(slide, 4.0, 4.85, 3.3, 1.0, fill=PANEL, border=CYAN)
add_text(slide, 4.0, 4.97, 3.3, 0.3, ["PROVIDERS"], 8.5, CYAN, True, align=PP_ALIGN.CENTER)
add_text(slide, 4.0, 5.25, 3.3, 0.3, ["cimwin32.dll · stdprov.dll"], 9.5, TEXT, align=PP_ALIGN.CENTER)
add_arrow(slide, 7.35, 3.82, 0.35, 0.2, ORANGE)
add_box(slide, 8.0, 3.25, 3.6, 1.25, fill=ORANGE_DARK, border=ORANGE)
add_text(slide, 8.0, 3.38, 3.6, 0.3, ["CIM REPOSITORY"], 8.5, ORANGE, True, align=PP_ALIGN.CENTER)
add_text(slide, 8.0, 3.68, 3.6, 0.55, ["OBJECTS.DATA", "Subscription sống qua reboot"], 9.5, TEXT, align=PP_ALIGN.CENTER, line_spacing=1.05)
add_arrow(slide, 9.8, 4.55, 0.2, 0.2, DIM)
add_box(slide, 8.0, 4.85, 3.6, 1.0, fill=PANEL, border=CYAN)
add_text(slide, 8.0, 4.97, 3.6, 0.3, ["MANAGED RESOURCES"], 8.5, CYAN, True, align=PP_ALIGN.CENTER)
add_text(slide, 8.0, 5.25, 3.6, 0.3, ["process · service · file · registry"], 9.5, TEXT, align=PP_ALIGN.CENTER)
add_text(slide, 0.65, 5.85, 3.0, 0.7, ["Đường đi: Client → Winmgmt → Provider → tài nguyên; object lưu trong repository."], 9.5, MUTED, line_spacing=1.1)
add_footer(slide, 4)
add_notes(slide, "Kiến trúc WMI: WBEM/CIM, client, Winmgmt, provider, CIM repository. Repository là nơi subscription tồn tại sau reboot.")

# --------------------------------------------------------------------------- #
# 05 - subscription
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "02 • CƠ CHẾ")
add_title(slide, "Một subscription là bộ ba object", "Filter quyết định khi nào; Consumer quyết định chạy gì; Binding nối hai object.")
objects = [
    ("__EventFilter", "KHI NÀO", "WQL query + EventNamespace\nVí dụ: __TimerEvent\nWHERE TimerID = '...'", CYAN),
    ("__FilterToConsumerBinding", "NỐI", "Trỏ Filter → Consumer\nThiếu binding = dangling\nKhông thực thi được.", ORANGE),
    ("__EventConsumer", "CHẠY GÌ", "CommandLineEventConsumer\nActiveScriptEventConsumer\nLogFile / SMTP / NTEventLog", CYAN),
]
for i, (name, tag, body, color) in enumerate(objects):
    x = 0.7 + i * 4.15
    add_box(slide, x, 1.85, 3.7, 1.95, fill=PANEL, border=color)
    add_text(slide, x + 0.2, 1.99, 3.3, 0.25, [tag], 8.5, color, True)
    add_text(slide, x + 0.2, 2.25, 3.3, 0.4, [name], 11.5, TEXT, True)
    add_text(slide, x + 0.2, 2.72, 3.3, 0.95, body.split("\n"), 10, MUTED, line_spacing=1.05)
    if i < 2:
        add_arrow(slide, x + 3.76, 2.75, 0.3, 0.18, color)
add_card(slide, 0.7, 4.2, 5.85, 1.9, "Transient vs Persistent", ["Transient: object trong RAM, mất sau reboot.", "Persistent: ghi vào CIM Repository, Winmgmt nạp lại sau reboot."], tag="VÒNG ĐỜI", accent=ORANGE, title_size=14, body_size=10.5)
add_card(slide, 6.75, 4.2, 5.85, 1.9, "3 loại trigger", ["Timer: __TimerEvent, root\\default", "Instance: __InstanceCreationEvent WITHIN n", "Extrinsic: MSFT_SCMEventLogEvent (built-in SCM)"], tag="WQL", accent=CYAN, title_size=14, body_size=10.5)
add_text(slide, 0.7, 6.4, 11.9, 0.3, ["Điểm mấu chốt: attacker không cần giữ process sống; WMI service giữ subscription và tự kích hoạt."], 11, TEXT, True)
add_footer(slide, 5)
add_notes(slide, "Ba object và ba trigger. Transient vs persistent là lý do WMI là persistence. Binding là điểm hay bị bỏ sót.")

# --------------------------------------------------------------------------- #
# 06 - lifecycle
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "02 • VÒNG ĐỜI")
add_title(slide, "Từ xâm nhập đến reboot", "Giai đoạn 2 tạo object; giai đoạn 3 chứng minh object sống lại.")
stages = [
    ("GĐ 1 · XÂM NHẬP", ["Initial Access", "Execution & PrivEsc", "Có quyền Admin/SYSTEM"], CYAN),
    ("GĐ 2 · THIẾT LẬP", ["Tạo __EventFilter", "Tạo __EventConsumer", "Tạo Binding", "Ghi CIM Repository"], ORANGE),
    ("GĐ 3 · REBOOT", ["Winmgmt nạp lại", "Khớp filter", "WmiPrvSE chạy consumer", "Kết nối lại / hành động"], GREEN),
]
for i, (tag, rows, color) in enumerate(stages):
    x = 0.7 + i * 4.15
    add_box(slide, x, 1.85, 3.7, 3.55, fill=PANEL, border=color)
    add_text(slide, x + 0.2, 2.0, 3.3, 0.25, [tag], 8.5, color, True)
    for j, row in enumerate(rows):
        y = 2.38 + j * 0.7
        add_box(slide, x + 0.2, y, 3.3, 0.52, fill=PANEL2, border=BORDER)
        add_text(slide, x + 0.32, y + 0.1, 3.05, 0.3, [row], 9.5, TEXT, True)
    if i < 2:
        add_arrow(slide, x + 3.78, 3.35, 0.3, 0.18, color)
add_text(slide, 0.7, 5.65, 11.9, 0.3, ["Event ID quan trọng"], 9, ORANGE, True)
for i, (eid, label) in enumerate((("5857", "provider start"), ("5858", "operation"), ("5859", "filter"), ("5860", "consumer"), ("5861", "subscription"))):
    x = 0.7 + i * 2.4
    add_chip(slide, x, 5.95, 2.2, f"{eid}  ·  {label}", MUTED)
add_text(slide, 0.7, 6.45, 11.9, 0.3, ["Ghi object vào root\\subscription yêu cầu quyền quản trị — đây là điều kiện tiên quyết."], 10.5, MUTED)
add_footer(slide, 6)
add_notes(slide, "Vòng đời: xâm nhập, tạo filter/consumer/binding, reboot. Event ID 5857-5861 là các mốc telemetry. Cần quyền admin/SYSTEM để ghi root\\subscription.")

# --------------------------------------------------------------------------- #
# 07 - PoC variants
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "03 • POC")
add_title(slide, "PoC: 5 biến thể có kiểm soát", "Cùng một marker text; thay đổi trigger hoặc consumer.")
rows = [
    ["Variant", "Trigger", "Consumer / payload", "Bằng chứng", "Điểm"],
    ["V1", "Timer 15 s", "CommandLine · cmd /c echo marker", "Live VM + reboot", "70 render\n60 live"],
    ["V2", "Process notepad.exe", "CommandLine · tên masquerade", "Dry-run render", "100"],
    ["V3", "Process notepad.exe", "PowerShell -EncodedCommand", "Dry-run render", "100"],
    ["V4", "Timer 300 s + root\\NT230Lab", "CommandLine · copy marker", "Dry-run render", "91"],
    ["V5", "Process notepad.exe", "ActiveScript · VBScript", "Dry-run render", "95"],
]
add_table(slide, 0.65, 1.85, 12.0, 4.2, rows, [0.9, 2.8, 4.85, 2.0, 1.45], font_size=10.5)
add_text(slide, 0.65, 6.2, 12.0, 0.55, ["V1 là bằng chứng live; V2-V5 là dry-run render. V2: notepad là trigger, consumer mới là cmd; dataset có thêm V6-V24 (low-noise, MOF, allow-list clone, registry WQL)."], 10.2, MUTED)
add_text(slide, 0.65, 6.65, 12.0, 0.3, ["Không variant nào có network thật, credential hay payload thứ hai."], 10.5, GREEN, True)
add_footer(slide, 7)
add_notes(slide, "5 biến thể PoC. V1 live, V2-V5 render. V2 dùng notepad làm trigger; consumer mới là cmd. Dataset mở rộng V6-V24.")

# --------------------------------------------------------------------------- #
# 08 - V1 flow
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "03 • LUỒNG THỰC THI")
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
    add_text(slide, x + 0.14, 2.43, 1.67, 0.9, body.split("\n"), 10.5, TEXT, True)
    if i < 4:
        add_arrow(slide, x + 2.0, 2.75, 0.3, 0.18, DIM)
add_box(slide, 0.7, 3.85, 7.1, 2.35, fill=PANEL2, border=BORDER)
add_text(slide, 0.9, 4.02, 6.7, 0.3, ["Process tree"], 13, ORANGE, True)
add_box(slide, 0.95, 4.45, 2.4, 0.55, fill=PANEL, border=CYAN)
add_text(slide, 0.95, 4.53, 2.4, 0.35, ["__TimerEvent"], 9, CYAN, True, align=PP_ALIGN.CENTER)
add_arrow(slide, 3.42, 4.63, 0.28, 0.16, DIM)
add_box(slide, 3.8, 4.45, 1.75, 0.55, fill=PANEL, border=ORANGE)
add_text(slide, 3.8, 4.53, 1.75, 0.35, ["WmiPrvSE.exe"], 9, ORANGE, True, align=PP_ALIGN.CENTER)
add_arrow(slide, 5.62, 4.63, 0.28, 0.16, DIM)
add_box(slide, 6.0, 4.45, 1.5, 0.55, fill=PANEL, border=GREEN)
add_text(slide, 6.0, 4.53, 1.5, 0.35, ["cmd.exe /c echo"], 8.5, GREEN, True, align=PP_ALIGN.CENTER)
add_text(slide, 0.95, 5.3, 6.5, 0.7, ["Filter nằm trong root\\subscription, nhưng event được phục vụ từ root\\default. Đặt sai namespace = filter tạo được nhưng không bao giờ fire."], 10.5, MUTED, line_spacing=1.05)
add_card(slide, 8.05, 3.85, 4.55, 2.35, "Evidence pack", ["reports/vm-live/out/marker.txt", "reports/vm-live/out/poc-v1.json", "reports/vm-live/out/repository.json", "reports/vm-live/out/wmi_activity.jsonl"], tag="LIVE V1", accent=GREEN, body_size=10.5)
add_text(slide, 8.2, 6.0, 4.2, 0.3, ["Detector: MALICIOUS 60/100"], 11, ORANGE, True)
add_footer(slide, 8)
add_notes(slide, "V1 flow: timer 15 giây, marker ~23 giây. Root\\default là bắt buộc. Evidence pack gồm marker, JSON, repository, event log.")

# --------------------------------------------------------------------------- #
# 09 - evidence/reboot
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "03 • BẰNG CHỨNG")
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
add_footer(slide, 9)
add_notes(slide, "Bằng chứng: marker, 3 object, 5861, collector, cleanup, reboot. Marker được tạo lại sau boot. Detector 60/100.")

# --------------------------------------------------------------------------- #
# 10 - safety
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "03 • AN TOÀN")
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
add_footer(slide, 10)
add_notes(slide, "An toàn: guard, prefix, cleanup, rollback. Không chạy -Force trên host vật lý.")

# --------------------------------------------------------------------------- #
# 11 - detector pipeline
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "04 • DETECTOR")
add_title(slide, "Một pipeline, ba nguồn dữ liệu", "Detector không import PoC; chỉ đọc schema telemetry.")
for i, name in enumerate(["repository.json", "wmi_activity.jsonl", "process_events.jsonl"]):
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
add_text(slide, 0.9, 5.45, 11.5, 0.5, ["python3 -m detector.cli scan --scenario data/scenarios/M8_allowlist_clone"], 12, TEXT, font="Consolas")
add_text(slide, 0.9, 5.78, 11.5, 0.3, ["→ MALICIOUS 100/100 · evidence R01/R06/R07/R10/R05/R08/R09/R13"], 10.5, GREEN, True)
add_footer(slide, 11)
add_notes(slide, "Pipeline: parser, rules, scoring, output. Detector độc lập với PoC. CLI là lớp mỏng.")

# --------------------------------------------------------------------------- #
# 12 - six layers
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "04 • TÍN HIỆU")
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
add_footer(slide, 12)
add_notes(slide, "Sáu lớp tín hiệu: repository, content, WQL, identity, event log, behaviour.")

# --------------------------------------------------------------------------- #
# 13 - rules
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "04 • RULE")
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
add_footer(slide, 13)
add_notes(slide, "14 rule. Critical: R02, R03, R14. Các rule chính: consumer class, encoded, network, LOLBin, WQL, identity, child process.")

# --------------------------------------------------------------------------- #
# 14 - scoring/critical override
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "04 • QUYẾT ĐỊNH")
add_title(slide, "Điểm chỉ để triage; critical thì block", "Additive score + allow-list + policy override.")
add_box(slide, 0.7, 1.85, 5.7, 3.25, fill=PANEL, border=BORDER)
add_text(slide, 0.9, 2.0, 5.3, 0.3, ["SCORING"], 9, CYAN, True)
add_text(slide, 0.9, 2.32, 5.3, 0.4, ["score = min(100, Σ weight)"], 17, TEXT, True, font="Consolas")
add_text(slide, 0.9, 2.95, 5.3, 1.9, ["≥ 60  →  malicious", "40-59  →  suspicious", "< 40  →  benign", "", "Allow-list khớp exact: filter name/namespace, consumer class/namespace, query, event namespace, CreatorSID."], 11.5, MUTED, line_spacing=1.15)
add_box(slide, 6.7, 1.85, 5.95, 3.25, fill=ORANGE_DARK, border=ORANGE)
add_text(slide, 6.9, 2.0, 5.5, 0.3, ["CRITICAL OVERRIDE"], 9, ORANGE, True)
add_text(slide, 6.9, 2.32, 5.5, 0.4, ["score = 100 · blocked = true"], 17, TEXT, True, font="Consolas")
add_text(slide, 6.9, 2.95, 5.5, 1.9, ["R02/R03/R14 trong consumer thực thi hoặc WmiPrvSE child", "→ policy = critical-override", "→ allow-list không được che", "→ tín hiệu cho EDR/SOAR, không tự kill process"], 11.5, TEXT, line_spacing=1.15)
add_box(slide, 0.7, 5.35, 11.95, 1.25, fill=PANEL2, border=BORDER)
add_text(slide, 0.9, 5.5, 11.5, 0.3, ["Ví dụ: powershell -e trong CommandLineEventConsumer"], 10, ORANGE, True)
add_text(slide, 0.9, 5.8, 11.5, 0.55, ["[malicious] [BLOCKED] 100  policy=critical-override   ·   cùng chuỗi trong LogFileEventConsumer.Text thì không critical vì không thực thi"], 11, TEXT, font="Consolas")
add_footer(slide, 14)
add_notes(slide, "Điểm để triage; critical override để không pha loãng tín hiệu mạnh. Chỉ áp dụng trong consumer thực thi / WmiPrvSE child.")

# --------------------------------------------------------------------------- #
# 15 - trace
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "04 • TRACE")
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
add_footer(slide, 15)
add_notes(slide, "Ba trace: B6 benign 39, M8 malicious 100, M21 blocked 100. M21 raw 75 nhưng R03 critical.")

# --------------------------------------------------------------------------- #
# 16 - dataset provenance
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "05 • DATASET")
add_title(slide, "40 scenario, 3 nguồn, một hợp đồng dữ liệu", "Không phải malware thật; có baseline thật, mô phỏng deterministic và VM held-out.")
sources = [
    ("REAL HOST", "data/live", "1 subscription SCM built-in · ~1.2k event WMI-Activity. B1 là bản chuẩn hóa từ export thật.", CYAN),
    ("SIMULATOR", "scenario_catalog.py", "B2-B16, M1-M24. Deterministic, không random, payload marker/TEST-NET-2.", ORANGE),
    ("VM HELD-OUT", "reports/vm-live", "V1 live + reboot. Không dùng để chọn rule/weight; dùng external validation.", GREEN),
]
for i, (tag, name, body, color) in enumerate(sources):
    x = 0.7 + i * 4.0
    add_box(slide, x, 1.85, 3.7, 2.35, fill=PANEL, border=color)
    add_text(slide, x + 0.2, 2.0, 3.3, 0.25, [tag], 8.5, color, True)
    add_text(slide, x + 0.2, 2.3, 3.3, 0.35, [name], 12, TEXT, True)
    add_text(slide, x + 0.2, 2.75, 3.3, 1.25, [body], 10, MUTED, line_spacing=1.08)
stats = [("40", "scenario", CYAN), ("16", "benign", GREEN), ("24", "malicious", ORANGE), ("24", "variant", ORANGE)]
for i, (num, label, color) in enumerate(stats):
    x = 0.7 + i * 3.0
    add_box(slide, x, 4.6, 2.7, 0.95, fill=PANEL, border=BORDER)
    add_text(slide, x + 0.15, 4.68, 0.9, 0.65, [num], 26, color, True)
    add_text(slide, x + 1.05, 4.9, 1.5, 0.3, [label], 10.5, MUTED, True)
add_box(slide, 0.7, 5.85, 11.95, 1.0, fill=PANEL2, border=BORDER)
add_text(slide, 0.9, 5.98, 11.5, 0.3, ["Provenance"], 9, ORANGE, True)
add_text(slide, 0.9, 6.28, 11.5, 0.4, ["B1: object SCM thật nhưng file trong data/scenarios là bản chuẩn hóa; raw ở data/live. Không có mẫu malware thật."], 10.5, MUTED)
add_footer(slide, 16)
add_notes(slide, "Dataset 40 scenario từ 3 nguồn: host thật, simulator, VM held-out. Không malware thật. B1 là normalized, raw ở data/live.")

# --------------------------------------------------------------------------- #
# 17 - metrics
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "05 • ĐÁNH GIÁ")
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
add_footer(slide, 17)
add_notes(slide, "Metrics: strict 23/0/16/1, triage 24/0/16/0. Bootstrap, ablation, perturbation, external. M6 FN strict duy nhất.")

# --------------------------------------------------------------------------- #
# 18 - limitations
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "05 • GIỚI HẠN")
add_title(slide, "Điều gì có thể làm kết quả sai?", "Không đọc 1.000 của triage như khả năng tổng quát.")
limits = [
    ("N=40, synthetic", "Bootstrap strict recall 0.857-1.000: độ bất định còn lớn; dataset do nhóm thiết kế.", CYAN),
    ("Một môi trường", "Chủ yếu Windows 10 22H2; chưa có Server, temporal drift hay nhiều phiên bản.", ORANGE),
    ("MOF & telemetry", "M7 mô phỏng MOF, chưa chạy mofcomp; R14 phụ thuộc Sysmon/EDR.", ORANGE),
    ("Triage không phải block", "Đổi principal của benign có thể làm triage FPR tăng; strict FPR vẫn 0.", RED),
]
for i, (title, body, color) in enumerate(limits):
    col, row = i % 2, i // 2
    x = 0.7 + col * 6.05
    y = 1.85 + row * 1.95
    add_card(slide, x, y, 5.8, 1.7, title, body, tag="LIMIT", accent=color, title_size=13, body_size=10.5)
add_box(slide, 0.7, 5.95, 11.95, 0.75, fill=ORANGE_DARK, border=ORANGE)
add_text(slide, 0.9, 6.08, 11.5, 0.3, ["Bài học: static-only có giới hạn; context (5861, process, identity) và policy layer quan trọng."], 11, TEXT, True)
add_footer(slide, 18)
add_notes(slide, "Giới hạn: N nhỏ, một môi trường, M7 mô phỏng MOF, R14 cần Sysmon, triage không auto-block. Đừng overclaim.")

# --------------------------------------------------------------------------- #
# 19 - rubric/repro
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "05 • MINH CHỨNG")
add_title(slide, "Rubric A/B/C/D và tái lập", "PoC thật + dataset có nhãn + detector giải thích + đánh giá tái lập.")
add_box(slide, 0.7, 1.85, 7.2, 3.6, fill=PANEL2, border=BORDER)
add_text(slide, 0.9, 2.0, 6.8, 0.3, ["CLI"], 9, ORANGE, True)
code = [
    "$ ./scripts/run_all.sh",
    "generated 40 scenarios ...",
    "strict: R=0.958  triage: R=1.000",
    "56 passed",
    "",
    "$ python3 scripts/update_checksums.py --check",
    "checksums ok (82 files)",
    "$ git status --short   # rỗng",
]
add_text(slide, 0.9, 2.35, 6.8, 2.9, code, 10.5, TEXT, font="Consolas", line_spacing=1.12)
rubric = [
    ("A", "PoC live + reboot", "VM V1, marker, detector 60/100", ORANGE),
    ("B", "24 variant + 16 benign", "trade-off, threshold, perturbation", CYAN),
    ("C", "14 rule · 6 lớp", "ablation, trace, critical override", GREEN),
    ("D", "metrics + CI", "56 test, 82 checksum, git sạch", RED),
]
for i, (letter, title, body, color) in enumerate(rubric):
    y = 1.85 + i * 1.0
    add_box(slide, 8.25, y, 4.4, 0.82, fill=PANEL, border=BORDER)
    add_text(slide, 8.42, y + 0.08, 0.45, 0.3, [letter], 15, color, True)
    add_text(slide, 8.95, y + 0.1, 3.5, 0.25, [title], 10.5, TEXT, True)
    add_text(slide, 8.95, y + 0.4, 3.5, 0.25, [body], 8.5, MUTED)
add_text(slide, 0.7, 5.8, 11.9, 0.4, ["Một lệnh tái lập dataset + report + test; report không drift."], 11, TEXT)
add_footer(slide, 19)
add_notes(slide, "Minh chứng rubric A/B/C/D và tái lập: run_all, 56 test, 82 checksum, git sạch.")

# --------------------------------------------------------------------------- #
# 20 - demo video placeholder
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "06 • DEMO")
add_title(slide, "Demo video: PoC + detector", "Video 16:29 · 1280×720 · 315 MB. Chèn vào khung 16:9 bên dưới; nên trim còn 2-4 phút khi trình bày.")
# 16:9 video frame
add_box(slide, 0.9, 1.85, 8.6, 4.84, fill=PANEL2, border=ORANGE, radius=0.03, line_width=1.2)
add_text(slide, 1.12, 2.02, 8.0, 0.25, ["VIDEO DEMO"], 8.5, ORANGE, True)
add_text(slide, 1.12, 6.25, 8.0, 0.25, ["16:29 · 1280×720 · MKV/H.264"], 8.5, MUTED, True)
# play button
add_box(slide, 4.62, 3.7, 1.12, 1.12, fill=ORANGE, border=ORANGE, radius=0.5)
add_text(slide, 4.62, 3.82, 1.12, 0.8, ["▶"], 30, BG, True, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
add_text(slide, 3.7, 5.05, 3.0, 0.3, ["Demo PoC + detector"], 11, TEXT, True, align=PP_ALIGN.CENTER)
# right panel
add_box(slide, 9.75, 1.85, 2.9, 4.84, fill=PANEL, border=BORDER)
add_text(slide, 9.95, 2.02, 2.5, 0.25, ["CHÈN VIDEO"], 8.5, CYAN, True)
add_text(slide, 9.95, 2.35, 2.5, 1.3, ["Insert → Video", "→ This Device...", "Chọn file .mkv", "(hoặc convert .mp4)"], 10.5, TEXT, line_spacing=1.15)
add_text(slide, 9.95, 3.85, 2.5, 0.25, ["GỢI Ý"], 8.5, ORANGE, True)
add_text(slide, 9.95, 4.18, 2.5, 1.8, ["PoC V1: tạo object + marker", "Detector: B6 / M8", "Reboot + cleanup", "", "Nếu cần, trim 2-4 phút."], 9.5, MUTED, line_spacing=1.15)
add_footer(slide, 20)
add_notes(slide, "Khung video 16:9 đã đặt sẵn. Trong PowerPoint: Insert -> Video -> This Device, chọn file MKV/MP4. Không nên nhúng nguyên file 315 MB; nên trim còn 2-4 phút hoặc link tới file cùng thư mục. Nếu trình chiếu trên máy khác, copy video đi kèm.")

# --------------------------------------------------------------------------- #
# 21 - takeaways
# --------------------------------------------------------------------------- #
slide = add_slide(prs)
add_kicker(slide, "TỔNG KẾT")
add_title(slide, "Ba điều cần nhớ", "Từ cơ chế đến bằng chứng và giới hạn.")
takeaways = [
    ("01", "WMI là công cụ hợp pháp bị lạm dụng", "Living off the Land: không cần mang theo binary lạ."),
    ("02", "Filter + Binding + Consumer = Persistence", "Ghi vào CIM Repository nên sống qua reboot; WmiPrvSE tự chạy lại."),
    ("03", "Phát hiện cần nhiều nguồn + context", "Repository, nội dung, WQL, identity, event log, behaviour; critical override."),
]
for i, (num, title, body) in enumerate(takeaways):
    x = 0.7 + i * 4.0
    add_box(slide, x, 1.85, 3.7, 2.2, fill=PANEL, border=ORANGE if i == 1 else BORDER)
    add_text(slide, x + 0.2, 2.0, 3.3, 0.3, [num], 10, ORANGE, True)
    add_text(slide, x + 0.2, 2.35, 3.3, 0.65, [title], 12.5, TEXT, True, line_spacing=1.0)
    add_text(slide, x + 0.2, 3.1, 3.3, 0.8, [body], 9.5, MUTED, line_spacing=1.05)
add_text(slide, 0.7, 4.6, 6.0, 1.1, ["Cảm ơn!"], 44, TEXT, True)
add_text(slide, 0.7, 5.6, 6.0, 0.4, ["Hỏi & đáp"], 15, MUTED)
add_text(slide, 7.4, 4.75, 5.2, 0.25, ["NHÓM THỰC HIỆN"], 8.5, DIM, True)
add_text(slide, 7.4, 5.05, 5.2, 0.3, ["Nhan_laptop · LVy-H · Sup3rshy"], 12, TEXT, True)
add_text(slide, 7.4, 5.45, 5.2, 0.3, ["NT230 · D12 · MITRE ATT&CK T1546.003"], 9.5, ORANGE)
add_footer(slide, 21)
add_notes(slide, "Ba điều: WMI bị lạm dụng, bộ ba object là persistence, phát hiện cần nhiều nguồn + context. Cảm ơn và Q&A.")

OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print(f"saved {OUT} ({len(prs.slides)} slides)")
