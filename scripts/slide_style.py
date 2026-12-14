"""Shared visual system for the D12 slide decks."""

from __future__ import annotations

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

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


def new_deck() -> Presentation:
    prs = Presentation()
    prs.slide_width = SW
    prs.slide_height = SH
    return prs


def add_slide(prs: Presentation):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_bg(slide)
    return slide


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
    add_text(slide, 0.65, 0.34, 11.8, 0.3, [text.upper()], 10, color, True)


def add_title(slide, title: str, subtitle: str | None = None, size: float = 30) -> None:
    add_text(slide, 0.65, 0.68, 12.0, 0.62, [title], size, TEXT, True, line_spacing=0.95)
    if subtitle:
        add_text(slide, 0.65, 1.33, 11.9, 0.4, [subtitle], 12, MUTED, False, line_spacing=1.0)


def add_footer(slide, number: int) -> None:
    add_text(slide, 0.65, 7.12, 8.0, 0.22, ["D12 - WMI Event Subscription Persistence"], 8.5, DIM)
    add_text(slide, 11.6, 7.12, 1.1, 0.22, [f"{number:02d}"], 8.5, DIM, align=PP_ALIGN.RIGHT)


def add_box(slide, x, y, w, h, fill=PANEL, border=BORDER, radius=0.08, line_width=1.0):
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


def add_bar(slide, x, y, w, h, score: int, color: RGBColor) -> None:
    add_box(slide, x, y, w, h, fill=PANEL2, border=BORDER, radius=0.2)
    add_box(slide, x, y, max(0.06, w * score / 100), h, fill=color, border=color, radius=0.2)


def add_notes(slide, text: str) -> None:
    slide.notes_slide.notes_text_frame.text = text
