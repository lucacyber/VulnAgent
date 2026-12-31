#!/usr/bin/env python3
"""Fill the Pegaso Project Work template with the report content.

The template is a 29-row table whose section labels are images; the editable cells are
the ones carrying the placeholder "Inserisci qui il testo". This script maps each
placeholder to a section, clears it, and writes formatted content in its place:
paragraphs, sub-headings, bullet and numbered lists, tables, monospaced code blocks and
the rendered UML diagrams.

    python scripts/build_report.py --template <path.docx> --out <path.docx>
"""

from __future__ import annotations

import argparse
import contextlib
import sys
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Emu, Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from report_content import METADATA, SECTIONS

DIAGRAMS = ROOT / "docs" / "diagrams"

#: Table row -> section key. Rows whose label is an image are left untouched.
ROW_MAP = {
    4: "nome",
    5: "matricola",
    6: "tema_n",
    7: "titolo_tema",
    8: "traccia_n",
    9: "titolo_traccia",
    10: "titolo_elaborato",
    13: "conoscenze",
    15: "fasi",
    17: "risorse",
    20: "obiettivi",
    22: "contestualizzazione",
    24: "progettuali",
    26: "applicazione",
    28: "valutazione",
}

BODY_FONT = "Times New Roman"
CODE_FONT = "Consolas"
ACCENT = RGBColor(0x1F, 0x3F, 0x63)


# --------------------------------------------------------------------------------------
# Low-level helpers
# --------------------------------------------------------------------------------------


def shade(element, colour: str) -> None:
    shading = OxmlElement("w:shd")
    shading.set(qn("w:val"), "clear")
    shading.set(qn("w:color"), "auto")
    shading.set(qn("w:fill"), colour)
    element.append(shading)


def clear_cell(cell) -> None:
    """Remove every paragraph from a cell, keeping one empty one to write into."""
    for paragraph in list(cell.paragraphs[1:]):
        paragraph._element.getparent().remove(paragraph._element)
    first = cell.paragraphs[0]
    for run in list(first.runs):
        run._element.getparent().remove(run._element)
    return first


def add_paragraph(cell, *, style: str | None = None):
    paragraph = cell.add_paragraph()
    if style:
        with contextlib.suppress(KeyError):
            paragraph.style = style
    return paragraph


def write_run(paragraph, text: str, *, bold=False, italic=False, size=11,
              font=BODY_FONT, colour: RGBColor | None = None):
    run = paragraph.add_run(text)
    run.bold = bold
    run.italic = italic
    run.font.name = font
    run.font.size = Pt(size)
    if colour is not None:
        run.font.color.rgb = colour
    # Word needs the east-asian font set too, or it silently substitutes.
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:eastAsia"), font)
    return run


def rich_text(paragraph, text: str, *, size=11, italic=False) -> None:
    """Render a string where **bold** and `code` spans are marked up inline."""
    import re

    for token in re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", text):
        if not token:
            continue
        if token.startswith("**") and token.endswith("**"):
            write_run(paragraph, token[2:-2], bold=True, size=size, italic=italic)
        elif token.startswith("`") and token.endswith("`"):
            write_run(paragraph, token[1:-1], font=CODE_FONT, size=size - 1.5, italic=italic)
        else:
            write_run(paragraph, token, size=size, italic=italic)


# --------------------------------------------------------------------------------------
# Block renderers
# --------------------------------------------------------------------------------------


def render_heading(cell, text: str, level: int = 2) -> None:
    paragraph = add_paragraph(cell)
    paragraph.paragraph_format.space_before = Pt(14 if level == 2 else 10)
    paragraph.paragraph_format.space_after = Pt(4)
    paragraph.paragraph_format.keep_with_next = True
    write_run(paragraph, text, bold=True, size=12.5 if level == 2 else 11.5, colour=ACCENT)


def render_paragraph(cell, text: str) -> None:
    paragraph = add_paragraph(cell)
    paragraph.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    paragraph.paragraph_format.space_after = Pt(7)
    paragraph.paragraph_format.line_spacing = 1.15
    rich_text(paragraph, text)


def render_list(cell, items: list[str], *, numbered: bool = False) -> None:
    for index, item in enumerate(items, start=1):
        paragraph = add_paragraph(cell)
        paragraph.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        paragraph.paragraph_format.left_indent = Inches(0.28)
        paragraph.paragraph_format.first_line_indent = Inches(-0.18)
        paragraph.paragraph_format.space_after = Pt(3)
        paragraph.paragraph_format.line_spacing = 1.1
        write_run(paragraph, f"{index}. " if numbered else "\u2022\u2003")
        rich_text(paragraph, item)


def render_code(cell, code: str, caption: str | None = None) -> None:
    for line in code.strip("\n").split("\n"):
        paragraph = add_paragraph(cell)
        paragraph.paragraph_format.left_indent = Inches(0.12)
        paragraph.paragraph_format.space_after = Pt(0)
        paragraph.paragraph_format.space_before = Pt(0)
        paragraph.paragraph_format.line_spacing = 1.0
        shade(paragraph._element.get_or_add_pPr(), "F4F6F8")
        write_run(paragraph, line or " ", font=CODE_FONT, size=8.5)
    if caption:
        render_caption(cell, caption)


def render_caption(cell, text: str) -> None:
    paragraph = add_paragraph(cell)
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    paragraph.paragraph_format.space_before = Pt(3)
    paragraph.paragraph_format.space_after = Pt(10)
    write_run(paragraph, text, italic=True, size=9)


#: Usable width inside the outer template cell, in twentieths of a point.
NESTED_TABLE_WIDTH_DXA = 9100


def _size_nested_table(table, rows: list[list[str]]) -> None:
    """Give a nested table a fixed layout and column widths proportional to content.

    Without this Word collapses the columns of a table nested inside another table to
    a few millimetres each, which breaks every word onto its own line.
    """
    columns = len(rows[0])
    weights = []
    for index in range(columns):
        longest = max(len(str(row[index])) for row in rows)
        weights.append(min(max(longest, 8), 60))
    total = sum(weights)
    widths = [int(NESTED_TABLE_WIDTH_DXA * w / total) for w in weights]

    table.autofit = False
    tbl_pr = table._tbl.tblPr
    for tag in ("w:tblW", "w:tblLayout"):
        existing = tbl_pr.find(qn(tag))
        if existing is not None:
            tbl_pr.remove(existing)
    tbl_w = OxmlElement("w:tblW")
    tbl_w.set(qn("w:w"), str(NESTED_TABLE_WIDTH_DXA))
    tbl_w.set(qn("w:type"), "dxa")
    tbl_pr.append(tbl_w)
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tbl_pr.append(layout)

    for row in table.rows:
        for index, table_cell in enumerate(row.cells):
            table_cell.width = Emu(widths[index] * 635)  # 1 dxa = 635 EMU


def render_table(cell, rows: list[list[str]], caption: str | None = None) -> None:
    columns = len(rows[0])
    table = cell.add_table(rows=len(rows), cols=columns)
    with contextlib.suppress(KeyError):
        table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    _size_nested_table(table, rows)
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            target = table.cell(r, c)
            paragraph = clear_cell(target)
            paragraph.paragraph_format.space_after = Pt(2)
            paragraph.paragraph_format.space_before = Pt(2)
            rich_text(paragraph, str(value), size=9)
            for run in paragraph.runs:
                run.bold = run.bold or (r == 0)
            if r == 0:
                shade(target._tc.get_or_add_tcPr(), "E8EFF7")
    if caption:
        render_caption(cell, caption)
    else:
        add_paragraph(cell)


def render_image(cell, filename: str, width: float, caption: str) -> None:
    path = DIAGRAMS / filename
    paragraph = add_paragraph(cell)
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    paragraph.paragraph_format.space_before = Pt(8)
    paragraph.paragraph_format.space_after = Pt(2)
    if path.exists():
        paragraph.add_run().add_picture(str(path), width=Inches(width))
    else:
        write_run(paragraph, f"[diagramma mancante: {filename}]", italic=True)
    render_caption(cell, caption)


def render_quote(cell, text: str) -> None:
    paragraph = add_paragraph(cell)
    paragraph.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    paragraph.paragraph_format.left_indent = Inches(0.3)
    paragraph.paragraph_format.right_indent = Inches(0.2)
    paragraph.paragraph_format.space_before = Pt(6)
    paragraph.paragraph_format.space_after = Pt(8)
    shade(paragraph._element.get_or_add_pPr(), "F7F9FC")
    rich_text(paragraph, text, size=10.5, italic=True)


RENDERERS = {
    "h": lambda cell, block: render_heading(cell, block[1], block[2] if len(block) > 2 else 2),
    "p": lambda cell, block: render_paragraph(cell, block[1]),
    "b": lambda cell, block: render_list(cell, block[1]),
    "n": lambda cell, block: render_list(cell, block[1], numbered=True),
    "code": lambda cell, block: render_code(cell, block[1],
                                            block[2] if len(block) > 2 else None),
    "table": lambda cell, block: render_table(cell, block[1],
                                              block[2] if len(block) > 2 else None),
    "img": lambda cell, block: render_image(cell, block[1], block[2], block[3]),
    "quote": lambda cell, block: render_quote(cell, block[1]),
}


# --------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------


def count_words(blocks) -> int:
    total = 0
    for block in blocks:
        kind = block[0]
        if kind in {"p", "h", "quote"}:
            total += len(str(block[1]).split())
        elif kind in {"b", "n"}:
            total += sum(len(item.split()) for item in block[1])
        elif kind == "table":
            total += sum(len(str(value).split()) for row in block[1] for value in row)
        elif kind == "img":
            total += len(block[3].split())
        elif kind == "code":
            total += len(block[1].split())
            if len(block) > 2:
                total += len(block[2].split())
    return total


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--template", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    document = Document(str(args.template))
    table = document.tables[0]

    total_words = 0
    for row_index, key in ROW_MAP.items():
        row_cells = table.rows[row_index].cells
        # Rows 4-10 are two-column: the label on the left is an image, the editable
        # placeholder is on the right. The section rows below are merged, so both
        # entries point at the same cell.
        cell = row_cells[1] if key in METADATA else row_cells[0]
        if key in METADATA:
            paragraph = clear_cell(cell)
            write_run(paragraph, METADATA[key], size=11)
            total_words += len(METADATA[key].split())
            continue

        if key not in SECTIONS:
            print(f"  row {row_index:>2}  {key:<20} SEZIONE NON PRESENTE - cella lasciata "
                  "con il segnaposto")
            continue

        blocks = SECTIONS[key]
        clear_cell(cell)
        # Remove the now-empty first paragraph so the section starts with its heading.
        first = cell.paragraphs[0]
        for block in blocks:
            RENDERERS[block[0]](cell, block)
        first._element.getparent().remove(first._element)
        words = count_words(blocks)
        total_words += words
        print(f"  row {row_index:>2}  {key:<20} {len(blocks):>3} blocchi  ~{words:>5} parole")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    document.save(str(args.out))
    print(f"\n{args.out}  ~{total_words} parole")
    if not 6000 <= total_words <= 10000:
        print("  ATTENZIONE: fuori dall'intervallo richiesto 6.000-10.000 parole")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
