#!/usr/bin/env python3
"""Build the capstone report (DOCX and PDF) from report_content.py.

Run from the project root after publishing the repository:

    python docs/report_builder/build_report.py --repo-url https://github.com/<you>/NetGuard --out .

Requirements: python-docx, reportlab, Pillow (all in requirements-dev.txt except python-docx).
Screenshots are read from screenshots/ and must already exist.
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

from report_content import TITLE, SUBTITLE, META, SECTIONS  # noqa: E402

PLACEHOLDER = "REPO_URL"


def _resolve(text, repo_url):
    return text.replace(PLACEHOLDER, repo_url)


def _check_images():
    missing = [b[1] for _, blocks in SECTIONS for b in blocks if b[0] == "img"
               if not os.path.exists(os.path.join(ROOT, b[1]))]
    if missing:
        raise SystemExit("Missing screenshots (capture them first, see docs/SCREENSHOTS.md): " + ", ".join(missing))


def build_docx(path, repo_url):
    from docx import Document
    from docx.shared import Inches, Pt
    from docx.enum.text import WD_ALIGN_PARAGRAPH

    doc = Document()
    doc.styles["Normal"].font.name = "Calibri"
    doc.styles["Normal"].font.size = Pt(10.5)
    t = doc.add_paragraph(); t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = t.add_run(TITLE); r.bold = True; r.font.size = Pt(20)
    s = doc.add_paragraph(); s.alignment = WD_ALIGN_PARAGRAPH.CENTER
    s.add_run(SUBTITLE).font.size = Pt(13)
    for label, value in META:
        p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run(f"{label}: ").bold = True
        p.add_run(_resolve(value, repo_url))
    for heading, blocks in SECTIONS:
        doc.add_heading(heading, level=1)
        for block in blocks:
            kind = block[0]
            if kind == "p":
                doc.add_paragraph(_resolve(block[1], repo_url))
            elif kind == "ul":
                for item in block[1]:
                    doc.add_paragraph(item, style="List Bullet")
            elif kind == "table":
                _, header, rows = block
                table = doc.add_table(rows=1, cols=len(header))
                table.style = "Light Grid Accent 1"
                for i, h in enumerate(header):
                    cell = table.rows[0].cells[i]
                    cell.text = h
                    cell.paragraphs[0].runs[0].bold = True
                for row in rows:
                    cells = table.add_row().cells
                    for i, v in enumerate(row):
                        cells[i].text = v
                doc.add_paragraph()
            elif kind == "img":
                _, rel, caption = block
                doc.add_picture(os.path.join(ROOT, rel), width=Inches(6.2))
                doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
                c = doc.add_paragraph(caption)
                c.alignment = WD_ALIGN_PARAGRAPH.CENTER
                c.runs[0].italic = True
                c.runs[0].font.size = Pt(9)
    doc.save(path)


def build_pdf(path, repo_url):
    from xml.sax.saxutils import escape
    from PIL import Image as PILImage
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import (KeepTogether, ListFlowable, ListItem, PageBreak, Paragraph,
                                    SimpleDocTemplate, Spacer, Image, Table, TableStyle)

    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=10, leading=14, spaceAfter=6)
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=14, spaceBefore=12, spaceAfter=6)
    cap = ParagraphStyle("cap", parent=body, fontSize=8.5, alignment=1, textColor=colors.HexColor("#444444"))
    th = ParagraphStyle("th", parent=body, fontName="Helvetica-Bold", textColor=colors.white, fontSize=9, leading=11)
    td = ParagraphStyle("td", parent=body, fontSize=9, leading=11, spaceAfter=0)

    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=2.2 * cm, rightMargin=2.2 * cm,
                            topMargin=2 * cm, bottomMargin=2 * cm, title=TITLE,
                            author="Prathamesh Dattatray Shirguppe")
    avail_w = A4[0] - 4.4 * cm
    story = [
        Spacer(1, 3 * cm),
        Paragraph(escape(TITLE), ParagraphStyle("t", parent=ss["Title"], fontSize=20, leading=25)),
        Spacer(1, 6),
        Paragraph(escape(SUBTITLE), ParagraphStyle("s", parent=body, alignment=1, fontSize=13)),
        Spacer(1, 1.2 * cm),
    ]
    for label, value in META:
        story.append(Paragraph(f"<b>{escape(label)}:</b> {escape(_resolve(value, repo_url))}",
                               ParagraphStyle("m", parent=body, alignment=1)))
    story.append(PageBreak())

    for heading, blocks in SECTIONS:
        story.append(Paragraph(escape(heading), h1))
        for block in blocks:
            kind = block[0]
            if kind == "p":
                story.append(Paragraph(escape(_resolve(block[1], repo_url)), body))
            elif kind == "ul":
                story.append(ListFlowable([ListItem(Paragraph(escape(i), body), leftIndent=12) for i in block[1]],
                                          bulletType="bullet", start="•", leftIndent=14))
                story.append(Spacer(1, 4))
            elif kind == "table":
                _, header, rows = block
                data = [[Paragraph(escape(h), th) for h in header]] + \
                       [[Paragraph(escape(c), td) for c in r] for r in rows]
                widths = [avail_w * 0.28, avail_w * 0.72] if len(header) == 2 else None
                tbl = Table(data, colWidths=widths, repeatRows=1)
                tbl.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2d44")),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#b9c3d1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f5f9")]),
                ]))
                story.append(tbl)
                story.append(Spacer(1, 8))
            elif kind == "img":
                _, rel, caption = block
                image_path = os.path.join(ROOT, rel)
                w, h = PILImage.open(image_path).size
                width, height = avail_w, avail_w * h / w
                max_h = 16.5 * cm
                if height > max_h:
                    height = max_h
                    width = height * w / h
                story.append(KeepTogether([Image(image_path, width=width, height=height),
                                           Paragraph(escape(caption), cap), Spacer(1, 10)]))
        story.append(Spacer(1, 4))

    def footer(canvas, d):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawRightString(A4[0] - 2.2 * cm, 1.2 * cm, f"NetGuard capstone report  |  page {d.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo-url", help="Published GitHub repository URL (https://...)")
    parser.add_argument("--draft", action="store_true",
                        help="Build a draft with the repository placeholder still shown")
    parser.add_argument("--out", default=ROOT, help="Output directory (default: project root)")
    args = parser.parse_args()
    if args.draft:
        args.repo_url = "[PASTE PUBLIC GITHUB URL HERE]"
    elif not args.repo_url or not args.repo_url.startswith("https://"):
        raise SystemExit("Give --repo-url https://... after publishing, or use --draft before publishing.")
    _check_images()
    os.makedirs(args.out, exist_ok=True)
    build_docx(os.path.join(args.out, "NetGuard_Capstone_Report.docx"), args.repo_url)
    build_pdf(os.path.join(args.out, "NetGuard_Capstone_Report.pdf"), args.repo_url)
    print("Built NetGuard_Capstone_Report.docx and .pdf in", os.path.abspath(args.out))


if __name__ == "__main__":
    main()
