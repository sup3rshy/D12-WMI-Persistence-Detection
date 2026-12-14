"""Rebuild the single "WMI Event Subscription là gì?" slide."""

from __future__ import annotations

import sys
from pathlib import Path

from pptx.enum.text import PP_ALIGN

sys.path.insert(0, str(Path(__file__).resolve().parent))

from slide_style import (
    BG, BORDER, CYAN, ORANGE, PANEL, PANEL2, TEXT, MUTED, RED, GREEN,
    add_box, add_card, add_footer, add_kicker, add_notes, add_slide,
    add_text, add_title, new_deck,
)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "reports" / "slides" / "slide-WMI-Event-Subscription-la-gi.pptx"

prs = new_deck()
slide = add_slide(prs)

# old-deck style vertical orange accent
add_box(slide, 0.38, 0.55, 0.08, 1.05, fill=ORANGE, border=ORANGE, radius=0.0, line_width=0)
add_kicker(slide, "TRONG TÂM ĐỀ TÀI • PERSISTENCE")
add_title(slide, "WMI Event Subscription là gì?", "Định nghĩa, cơ chế vận hành và lý do bị mã độc lạm dụng.", size=30)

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
        add_text(slide, x + 3.74, 2.7, 0.3, 0.3, ["→"], 18, color, True, align=PP_ALIGN.CENTER)

add_card(
    slide, 0.7, 4.1, 5.85, 1.85,
    "Cơ chế lắng nghe sự kiện",
    ["WMI Event Subscription cho phép Windows tự động thực thi hành động đã đăng ký khi một sự kiện hệ thống xảy ra."],
    tag="ĐỊNH NGHĨA", accent=CYAN, title_size=13.5, body_size=10.5,
)
add_card(
    slide, 6.75, 4.1, 5.85, 1.85,
    "Persistence sống qua reboot",
    ["Lưu trong CIM Repository (OBJECTS.DATA)", "Không cần process attacker còn sống", "Winmgmt tự nạp lại sau reboot", "Tạo object cần quyền Admin/SYSTEM"],
    tag="VÌ SAO BỊ LẠM DỤNG", accent=ORANGE, title_size=13.5, body_size=10.5,
)

add_box(slide, 0.7, 6.22, 11.9, 0.5, fill=PANEL2, border=BORDER)
add_text(slide, 0.9, 6.33, 11.5, 0.3, ["Filter + Binding + Consumer nằm trong CIM Repository → Winmgmt tự kích hoạt lại sau reboot."], 10.5, TEXT, True)
add_footer(slide, 10)
add_notes(slide, "Slide thay thế đúng cho slide 'WMI Event Subscription là gì?'. Nội dung: định nghĩa, 3 object, vì sao persistence sống qua reboot. Có thể copy slide này vào deck gốc.")

OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print(f"saved {OUT} ({len(prs.slides)} slide)")
