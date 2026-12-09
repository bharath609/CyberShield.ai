"""Build the CyberShield AI report as HTML, PDF-ready, and DOCX.

Usage:
    python docs/report/build_report.py

Outputs (next to this script):
    CyberShield-AI-Report.html
    CyberShield-AI-Report.docx

The PDF is produced separately with Microsoft Edge in headless mode; see the
command in the project notes or the shell invocation used to build the release.
"""

from __future__ import annotations

import re
from pathlib import Path

import markdown
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "CyberShield-AI-Report.md"
HTML_OUT = ROOT / "CyberShield-AI-Report.html"
DOCX_OUT = ROOT / "CyberShield-AI-Report.docx"

INK = RGBColor(0x24, 0x1F, 0x1B)
BURGUNDY = RGBColor(0x8C, 0x2F, 0x3D)
AMBER = RGBColor(0xA8, 0x76, 0x1F)
MUTED = RGBColor(0x6B, 0x61, 0x56)
CREAM = "F4EFE6"
PAPER = "FBF8F2"
BORDER = "D8CFC1"


# ---------------------------------------------------------------------------
# HTML / PDF
# ---------------------------------------------------------------------------


def architecture_svg() -> str:
    return """
<div class="arch">
<svg viewBox="0 0 900 520" xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI, Arial, sans-serif">
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 0 L 10 5 L 0 10 z" fill="#8c2f3d"/>
    </marker>
  </defs>

  <rect x="12" y="12" width="876" height="420" rx="10" fill="#fbf8f2" stroke="#d8cfc1" stroke-dasharray="7 5"/>
  <text x="34" y="44" font-size="13" font-weight="700" fill="#8c2f3d" letter-spacing="1.2">DESKTOP APPLICATION · ONE PROCESS</text>

  <!-- UI -->
  <rect x="40" y="92" width="250" height="170" rx="8" fill="#ffffff" stroke="#8c2f3d" stroke-width="1.6"/>
  <text x="62" y="124" font-size="16" font-weight="700" fill="#241f1b">React + TypeScript UI</text>
  <text x="62" y="147" font-size="12" fill="#6b6156">Vite production build</text>
  <text x="62" y="176" font-size="12.5" fill="#4a3f35">Dashboard · Incidents</text>
  <text x="62" y="196" font-size="12.5" fill="#4a3f35">Events · Rules</text>
  <text x="62" y="216" font-size="12.5" fill="#4a3f35">Scenario Lab</text>
  <text x="62" y="240" font-size="11" fill="#8b8175">served by the same process</text>

  <!-- FastAPI -->
  <rect x="360" y="66" width="500" height="330" rx="8" fill="#f7f2ea" stroke="#c9b8a8"/>
  <text x="382" y="94" font-size="16" font-weight="700" fill="#241f1b">FastAPI application</text>
  <text x="382" y="114" font-size="12" fill="#6b6156">REST API · SPA hosting · health checks</text>

  <rect x="390" y="128" width="440" height="72" rx="6" fill="#ffffff" stroke="#d8cfc1"/>
  <text x="410" y="155" font-size="14" font-weight="600" fill="#241f1b">Detection engine</text>
  <text x="410" y="176" font-size="11.5" fill="#6b6156">5 deterministic rules + incident correlation</text>

  <rect x="390" y="232" width="440" height="72" rx="6" fill="#ffffff" stroke="#d8cfc1"/>
  <text x="410" y="259" font-size="14" font-weight="600" fill="#241f1b">SQLAlchemy + SQLite</text>
  <text x="410" y="280" font-size="11.5" fill="#6b6156">events · findings · incidents · notes</text>

  <rect x="390" y="336" width="440" height="60" rx="6" fill="#ffffff" stroke="#d8cfc1" stroke-dasharray="5 4"/>
  <text x="410" y="362" font-size="14" font-weight="600" fill="#241f1b">Optional AI adapter</text>
  <text x="410" y="382" font-size="11.5" fill="#6b6156">OpenAI-compatible · off by default · validated + cached</text>

  <!-- UI <-> API -->
  <line x1="290" y1="177" x2="360" y2="177" stroke="#8c2f3d" stroke-width="1.8" marker-start="url(#arrow)" marker-end="url(#arrow)"/>
  <text x="296" y="166" font-size="10.5" fill="#8c2f3d" font-weight="600">HTTP / JSON</text>

  <!-- Detection -> DB -->
  <line x1="610" y1="200" x2="610" y2="232" stroke="#8c2f3d" stroke-width="1.8" marker-end="url(#arrow)"/>
  <text x="620" y="221" font-size="10.5" fill="#6b6156">persist</text>

  <!-- DB -> AI -->
  <line x1="610" y1="304" x2="610" y2="336" stroke="#8c2f3d" stroke-width="1.8" stroke-dasharray="5 4" marker-end="url(#arrow)"/>
  <text x="620" y="325" font-size="10.5" fill="#6b6156">on request</text>

  <text x="34" y="466" font-size="12" fill="#4a3f35">Data stays local: <tspan font-weight="600">cybershield.db · logs · optional .env</tspan></text>
  <text x="34" y="488" font-size="11" fill="#8b8175">No cloud account · no telemetry · no API key required</text>
</svg>
</div>
"""


def build_html(md_text: str) -> None:
    body = markdown.markdown(
        md_text,
        extensions=["tables", "fenced_code", "toc", "sane_lists", "attr_list"],
    )

    # Drop the Markdown title block: the HTML cover replaces it.
    if "<hr />" in body:
        body = body.split("<hr />", 1)[1]

    # Replace the ASCII architecture block with a vector diagram in the PDF/HTML.
    body = re.sub(
        r"<h2 id=\"table-of-contents\">",
        '<h2 id="table-of-contents" class="no-break">',
        body,
        count=1,
    )

    # Replace the ASCII architecture block with a vector diagram in the PDF/HTML.
    body = re.sub(
        r"<pre><code[^>]*>.*?Desktop application.*?</code></pre>",
        architecture_svg(),
        body,
        count=1,
        flags=re.S,
    )

    # Short tables read badly when split across a page break.
    def keep_small(match: re.Match[str]) -> str:
        table = match.group(0)
        if table.count("<tr") <= 9:
            return table.replace("<table>", '<table class="keep">', 1)
        return table

    body = re.sub(r"<table>.*?</table>", keep_small, body, flags=re.S)

    template = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CyberShield AI — Project Report</title>
<style>
  @page {{
    size: A4;
    margin: 20mm 17mm 18mm 17mm;
  }}

  * {{ box-sizing: border-box; }}

  html {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}

  body {{
    margin: 0;
    font-family: Georgia, 'Times New Roman', serif;
    color: #241f1b;
    font-size: 10.4pt;
    line-height: 1.55;
    background: #ffffff;
  }}

  a {{ color: #8c2f3d; text-decoration: none; }}

  /* ---------------- Cover ---------------- */
  .cover {{
    min-height: 257mm;
    padding: 26mm 20mm 18mm 20mm;
    background: #{CREAM};
    border-top: 10mm solid #8c2f3d;
    position: relative;
    page-break-after: always;
  }}
  .cover .mark {{
    width: 26mm; height: 26mm;
    background: #8c2f3d;
    color: #f4efe6;
    font-family: 'Segoe UI', Arial, sans-serif;
    font-weight: 800;
    font-size: 20pt;
    display: flex; align-items: center; justify-content: center;
    border-radius: 4mm;
    letter-spacing: 1px;
  }}
  .cover .kicker {{
    margin-top: 34mm;
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 9pt;
    letter-spacing: 3px;
    text-transform: uppercase;
    color: #8c2f3d;
    font-weight: 700;
  }}
  .cover h1 {{
    font-size: 40pt;
    line-height: 1.02;
    margin: 6mm 0 4mm 0;
    color: #241f1b;
    letter-spacing: -0.02em;
    border: 0;
    padding: 0;
    break-before: avoid;
  }}
  .cover .sub {{
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 16pt;
    font-weight: 600;
    color: #4a3f35;
    margin: 0 0 7mm 0;
  }}
  .cover .tagline {{
    font-style: italic;
    font-size: 12pt;
    color: #6b6156;
    max-width: 130mm;
    margin-bottom: 18mm;
  }}
  .cover .rule {{ height: 2px; background: #8c2f3d; width: 46mm; margin: 0 0 8mm 0; }}
  .cover .meta {{
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 9.6pt;
    color: #4a3f35;
    line-height: 1.9;
  }}
  .cover .meta strong {{ color: #241f1b; }}
  .cover .foot {{
    position: absolute; left: 20mm; right: 20mm; bottom: 16mm;
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 8pt; color: #8b8175;
    border-top: 1px solid #d8cfc1; padding-top: 3mm;
    display: flex; justify-content: space-between;
  }}

  /* ---------------- Body ---------------- */
  h2 {{
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 18pt;
    color: #8c2f3d;
    margin: 0 0 5mm 0;
    padding-bottom: 2mm;
    border-bottom: 1px solid #d8cfc1;
    break-before: page;
    break-after: avoid;
  }}
  h2:first-of-type {{ break-before: auto; }}
  h2.no-break {{ break-before: auto; }}
  h3 {{
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 12.5pt;
    color: #241f1b;
    margin: 7mm 0 2.5mm 0;
    break-after: avoid;
  }}
  h4 {{
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 10.8pt;
    color: #4a3f35;
    margin: 5mm 0 2mm 0;
    break-after: avoid;
  }}
  p {{ margin: 0 0 3mm 0; }}
  strong {{ color: #1d1915; }}
  em {{ color: #4a3f35; }}
  ul, ol {{ margin: 0 0 3mm 0; padding-left: 6mm; }}
  li {{ margin-bottom: 1.2mm; }}
  hr {{ border: 0; border-top: 1px solid #d8cfc1; margin: 6mm 0; }}
  /* A rule directly before a section heading would land alone on its own page. */
  hr:has(+ h2) {{ display: none; }}

  blockquote {{
    margin: 5mm 0;
    padding: 3.5mm 5mm;
    background: #f7f2ea;
    border-left: 3px solid #8c2f3d;
    color: #3a312a;
    font-size: 10.6pt;
  }}
  blockquote p {{ margin: 0; }}

  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 3mm 0 5mm 0;
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 8.2pt;
    line-height: 1.35;
    break-inside: auto;
  }}
  thead {{ display: table-header-group; }}
  tr {{ break-inside: avoid; }}
  th {{
    background: #8c2f3d;
    color: #fbf8f2;
    text-align: left;
    font-weight: 650;
    padding: 2mm 2.2mm;
    border: 1px solid #7a2834;
  }}
  td {{
    padding: 1.8mm 2.2mm;
    border: 1px solid {BORDER};
    vertical-align: top;
  }}
  tbody tr:nth-child(even) td {{ background: #faf6ef; }}
  table.keep {{ break-inside: avoid; }}

  pre {{
    background: #f7f2ea;
    border: 1px solid {BORDER};
    border-radius: 2mm;
    padding: 3.5mm 4mm;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 7.4pt;
    line-height: 1.35;
    white-space: pre-wrap;
    break-inside: avoid;
    margin: 3mm 0 5mm 0;
  }}
  code {{
    font-family: Consolas, 'Courier New', monospace;
    font-size: 0.88em;
    background: #f1ebe1;
    padding: 0.2mm 1mm;
    border-radius: 1mm;
  }}
  pre code {{ background: transparent; padding: 0; font-size: 1em; }}

  .toc-note {{
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 8.5pt;
    color: #6b6156;
  }}

  .arch {{
    margin: 4mm 0 6mm 0;
    break-inside: avoid;
  }}
  .arch svg {{ width: 100%; height: auto; }}
</style>
</head>
<body>
  <section class="cover">
    <div class="mark">CS</div>
    <div class="kicker">Project report · Technical dossier</div>
    <h1>CyberShield AI</h1>
    <div class="sub">A local, defensive security-operations console<br/>with an honest blind-spot lab</div>
    <div class="rule"></div>
    <div class="tagline">
      Detection you can inspect. Coverage you can measure. Blind spots you can see.
    </div>
    <div class="meta">
      <div><strong>Version</strong> &nbsp;1.0.0</div>
      <div><strong>Date</strong> &nbsp;December 2026</div>
      <div><strong>License</strong> &nbsp;MIT</div>
      <div><strong>Repository</strong> &nbsp;github.com/bharath609/CyberShield.ai</div>
      <div><strong>Download</strong> &nbsp;github.com/bharath609/CyberShield.ai/releases/latest</div>
    </div>
    <div class="foot">
      <span>CyberShield AI — Project Report</span>
      <span>Defensive analysis only</span>
    </div>
  </section>

  {body}
</body>
</html>
"""
    HTML_OUT.write_text(template, encoding="utf-8")
    print(f"wrote {HTML_OUT}")


# ---------------------------------------------------------------------------
# DOCX
# ---------------------------------------------------------------------------


def _shade(element, fill: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    element.append(shd)


def _set_cell_shading(cell, fill: str) -> None:
    _shade(cell._tc.get_or_add_tcPr(), fill)


def _add_hyperlink(paragraph, url: str, text: str) -> None:
    part = paragraph.part
    r_id = part.relate_to(
        url,
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
        is_external=True,
    )
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("r:id"), r_id)
    run = OxmlElement("w:r")
    r_pr = OxmlElement("w:rPr")
    color = OxmlElement("w:color")
    color.set(qn("w:val"), "8C2F3D")
    r_pr.append(color)
    underline = OxmlElement("w:u")
    underline.set(qn("w:val"), "single")
    r_pr.append(underline)
    run.append(r_pr)
    t = OxmlElement("w:t")
    t.text = text
    run.append(t)
    hyperlink.append(run)
    paragraph._p.append(hyperlink)


INLINE_RE = re.compile(
    r"(\*\*.+?\*\*|`.+?`|\[[^\]]+\]\([^)]+\)|<https?://[^>]+>|\*[^*]+\*)"
)


def add_inline(paragraph, text: str) -> None:
    """Add text with **bold**, *italic*, `code`, and [links](url)."""
    for token in INLINE_RE.split(text):
        if not token:
            continue
        if token.startswith("**") and token.endswith("**"):
            run = paragraph.add_run(token[2:-2])
            run.bold = True
        elif token.startswith("`") and token.endswith("`"):
            run = paragraph.add_run(token[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(8.5)
            run.font.color.rgb = RGBColor(0x6B, 0x3A, 0x2A)
        elif token.startswith("[") and "](" in token:
            match = re.match(r"\[([^\]]+)\]\(([^)]+)\)", token)
            if match:
                label, url = match.group(1), match.group(2)
                if url.startswith("#"):
                    # In-document anchors do not survive Markdown-to-DOCX, so
                    # keep the label as plain text instead of a dead link.
                    paragraph.add_run(label)
                else:
                    _add_hyperlink(paragraph, url, label)
            else:
                paragraph.add_run(token)
        elif token.startswith("<http") and token.endswith(">"):
            url = token[1:-1]
            _add_hyperlink(paragraph, url, url)
        elif token.startswith("*") and token.endswith("*"):
            run = paragraph.add_run(token[1:-1])
            run.italic = True
        else:
            paragraph.add_run(token)


def add_hr(document) -> None:
    paragraph = document.add_paragraph()
    paragraph.paragraph_format.space_before = Pt(4)
    paragraph.paragraph_format.space_after = Pt(4)
    p_pr = paragraph._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "6")
    bottom.set(qn("w:space"), "1")
    bottom.set(qn("w:color"), BORDER)
    borders.append(bottom)
    p_pr.append(borders)


def add_page_number_footer(section) -> None:
    footer = section.footer
    paragraph = footer.paragraphs[0]
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = paragraph.add_run("CyberShield AI · Project Report · v1.0.0  ·  ")
    run.font.size = Pt(8)
    run.font.name = "Segoe UI"
    run.font.color.rgb = MUTED

    field_begin = OxmlElement("w:fldChar")
    field_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    field_end = OxmlElement("w:fldChar")
    field_end.set(qn("w:fldCharType"), "end")

    num_run = paragraph.add_run()
    num_run.font.size = Pt(8)
    num_run.font.name = "Segoe UI"
    num_run.font.color.rgb = MUTED
    num_run._r.append(field_begin)
    num_run._r.append(instr)
    num_run._r.append(field_end)


def setup_document() -> Document:
    document = Document()

    section = document.sections[0]
    section.page_height = Cm(29.7)
    section.page_width = Cm(21.0)
    section.top_margin = Cm(2.0)
    section.bottom_margin = Cm(1.9)
    section.left_margin = Cm(1.9)
    section.right_margin = Cm(1.9)

    styles = document.styles
    normal = styles["Normal"]
    normal.font.name = "Georgia"
    normal.font.size = Pt(10.5)
    normal.font.color.rgb = INK
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.25

    for name, size, color, before, after in (
        ("Heading 1", 18, BURGUNDY, 0, 10),
        ("Heading 2", 13, INK, 14, 6),
        ("Heading 3", 11, RGBColor(0x4A, 0x3F, 0x35), 10, 4),
    ):
        style = styles[name]
        style.font.name = "Segoe UI"
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = color
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(after)
        style.paragraph_format.keep_with_next = True

    add_page_number_footer(section)

    props = document.core_properties
    props.title = "CyberShield AI — Project Report and Technical Dossier"
    props.subject = "Local defensive security-operations console"
    props.author = "CyberShield AI"
    props.comments = "Version 1.0.0 · MIT License"
    props.keywords = "cybersecurity, SOC, detection engineering, MITRE ATT&CK, FastAPI, React"

    return document


def add_cover(document: Document) -> None:
    for _ in range(3):
        document.add_paragraph()

    mark = document.add_paragraph()
    mark.alignment = WD_ALIGN_PARAGRAPH.LEFT
    run = mark.add_run("CS")
    run.font.name = "Segoe UI"
    run.font.size = Pt(28)
    run.font.bold = True
    run.font.color.rgb = BURGUNDY

    kicker = document.add_paragraph()
    run = kicker.add_run("PROJECT REPORT · TECHNICAL DOSSIER")
    run.font.name = "Segoe UI"
    run.font.size = Pt(9)
    run.font.bold = True
    run.font.color.rgb = BURGUNDY
    run.font.all_caps = True
    kicker.paragraph_format.space_before = Pt(18)
    kicker.paragraph_format.space_after = Pt(4)

    title = document.add_paragraph()
    run = title.add_run("CyberShield AI")
    run.font.name = "Georgia"
    run.font.size = Pt(40)
    run.font.bold = True
    run.font.color.rgb = INK
    title.paragraph_format.space_after = Pt(4)

    subtitle = document.add_paragraph()
    run = subtitle.add_run("A local, defensive security-operations console\nwith an honest blind-spot lab")
    run.font.name = "Segoe UI"
    run.font.size = Pt(15)
    run.font.color.rgb = RGBColor(0x4A, 0x3F, 0x35)
    subtitle.paragraph_format.space_after = Pt(18)

    tagline = document.add_paragraph()
    run = tagline.add_run(
        "Detection you can inspect. Coverage you can measure. Blind spots you can see."
    )
    run.italic = True
    run.font.size = Pt(11.5)
    run.font.color.rgb = MUTED
    tagline.paragraph_format.space_after = Pt(26)

    meta_rows = [
        ("Version", "1.0.0"),
        ("Date", "December 2026"),
        ("License", "MIT"),
        ("Repository", "github.com/bharath609/CyberShield.ai"),
        ("Download", "github.com/bharath609/CyberShield.ai/releases/latest"),
    ]
    table = document.add_table(rows=len(meta_rows), cols=2)
    table.alignment = WD_TABLE_ALIGNMENT.LEFT
    table.autofit = False
    table.columns[0].width = Inches(1.2)
    table.columns[1].width = Inches(4.6)
    for index, (label, value) in enumerate(meta_rows):
        left, right = table.rows[index].cells
        left.width = Inches(1.2)
        right.width = Inches(4.6)
        p = left.paragraphs[0]
        r = p.add_run(label)
        r.font.name = "Segoe UI"
        r.font.size = Pt(9)
        r.font.bold = True
        r.font.color.rgb = INK
        p2 = right.paragraphs[0]
        if value.startswith("github.com"):
            _add_hyperlink(p2, "https://" + value, value)
        else:
            r2 = p2.add_run(value)
            r2.font.name = "Segoe UI"
            r2.font.size = Pt(9)
            r2.font.color.rgb = RGBColor(0x4A, 0x3F, 0x35)

    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def add_table(document: Document, rows: list[list[str]]) -> None:
    if not rows:
        return
    header, *body = rows
    table = document.add_table(rows=1, cols=len(header))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True

    header_cells = table.rows[0].cells
    for index, text in enumerate(header):
        cell = header_cells[index]
        _set_cell_shading(cell, "8C2F3D")
        paragraph = cell.paragraphs[0]
        paragraph.paragraph_format.space_after = Pt(0)
        run = paragraph.add_run(re.sub(r"[*`]", "", text).strip())
        run.font.name = "Segoe UI"
        run.font.size = Pt(8)
        run.font.bold = True
        run.font.color.rgb = RGBColor(0xFB, 0xF8, 0xF2)

    for row_index, row in enumerate(body):
        cells = table.add_row().cells
        for index, text in enumerate(row):
            cell = cells[index]
            if row_index % 2 == 1:
                _set_cell_shading(cell, "FAF6EF")
            paragraph = cell.paragraphs[0]
            paragraph.paragraph_format.space_after = Pt(0)
            add_inline(paragraph, text.strip())
            for run in paragraph.runs:
                run.font.name = "Segoe UI"
                run.font.size = Pt(8)

    document.add_paragraph().paragraph_format.space_after = Pt(2)


ARCH_LAYERS = [
    ["Layer", "Responsibility"],
    ["Desktop shell", "PyInstaller one-folder bundle, PyWebView/WebView2 window, single process"],
    ["React + TypeScript UI", "Dashboard, events, incidents, rules, Scenario Lab; compiled by Vite and served by FastAPI"],
    ["FastAPI application", "REST API, SPA hosting, health checks, OpenAPI documentation"],
    ["Detection engine", "Five deterministic rules, finding persistence, incident correlation, scenario replay"],
    ["SQLAlchemy + SQLite", "Events, findings, incidents, and notes in one local database file"],
    ["Optional AI adapter", "OpenAI-compatible client, off by default, schema-validated, cached, fallback-safe"],
]


def add_code_block(document: Document, lines: list[str]) -> None:
    # The component map is ASCII art in Markdown; Word gets a labelled table.
    if any("Desktop application" in line for line in lines):
        add_table(document, ARCH_LAYERS)
        return

    for line in lines:
        paragraph = document.add_paragraph()
        paragraph.paragraph_format.space_before = Pt(0)
        paragraph.paragraph_format.space_after = Pt(0)
        paragraph.paragraph_format.line_spacing = 1.0
        p_pr = paragraph._p.get_or_add_pPr()
        _shade(p_pr, "F7F2EA")
        run = paragraph.add_run(line if line else " ")
        run.font.name = "Consolas"
        run.font.size = Pt(7.5)
        run.font.color.rgb = RGBColor(0x3A, 0x31, 0x2A)
    spacer = document.add_paragraph()
    spacer.paragraph_format.space_after = Pt(2)


def parse_table(lines: list[str]) -> list[list[str]]:
    rows: list[list[str]] = []
    for line in lines:
        stripped = line.strip().strip("|")
        if not stripped:
            continue
        if re.fullmatch(r":?-{2,}:?(\s*\|\s*:?-{2,}:?)*", stripped.replace(" ", "")):
            continue
        cells = [cell.strip() for cell in stripped.split("|")]
        rows.append(cells)
    return rows


def build_docx(md_text: str) -> None:
    document = setup_document()
    add_cover(document)

    lines = md_text.splitlines()

    # Skip the Markdown cover block up to the first horizontal rule.
    start = 0
    for index, line in enumerate(lines):
        if line.strip() == "---":
            start = index + 1
            break
    lines = lines[start:]

    paragraph_buffer: list[str] = []
    table_buffer: list[str] = []
    code_buffer: list[str] = []
    in_code = False
    first_heading = True

    def flush_paragraph() -> None:
        nonlocal paragraph_buffer
        if not paragraph_buffer:
            return
        text = " ".join(part.strip() for part in paragraph_buffer).strip()
        paragraph_buffer = []
        if not text:
            return
        if text.startswith(">"):
            text = text.lstrip("> ").strip()
            paragraph = document.add_paragraph(style="Intense Quote")
        else:
            paragraph = document.add_paragraph()
        add_inline(paragraph, text)

    def flush_table() -> None:
        nonlocal table_buffer
        if not table_buffer:
            return
        rows = parse_table(table_buffer)
        table_buffer = []
        add_table(document, rows)

    for raw_line in lines:
        line = raw_line.rstrip("\n")

        if line.strip().startswith("```"):
            if in_code:
                add_code_block(document, code_buffer)
                code_buffer = []
                in_code = False
            else:
                flush_paragraph()
                flush_table()
                in_code = True
            continue

        if in_code:
            code_buffer.append(line)
            continue

        if line.strip() == "---":
            flush_paragraph()
            flush_table()
            add_hr(document)
            continue

        if line.startswith("|") and line.strip().endswith("|"):
            flush_paragraph()
            table_buffer.append(line)
            continue

        if table_buffer and not line.startswith("|"):
            flush_table()

        heading = re.match(r"^(#{1,6})\s+(.*)$", line)
        if heading:
            flush_paragraph()
            flush_table()
            level = len(heading.group(1))
            text = heading.group(2).strip()
            if level == 1:
                # The report title is on the cover.
                continue
            if level == 2:
                heading_paragraph = document.add_heading(text, level=1)
                if not first_heading and text.lower() != "table of contents":
                    heading_paragraph.paragraph_format.page_break_before = True
                first_heading = False
            elif level == 3:
                document.add_heading(text, level=2)
            else:
                document.add_heading(text, level=3)
            continue

        bullet = re.match(r"^\s*[-*]\s+(.*)$", line)
        numbered = re.match(r"^\s*(\d+)[.)]\s+(.*)$", line)
        if bullet:
            flush_paragraph()
            paragraph = document.add_paragraph(style="List Bullet")
            add_inline(paragraph, bullet.group(1))
            continue
        if numbered:
            # Manual numbering: Word's List Number style keeps counting across
            # the whole document, which would break every list after the first.
            flush_paragraph()
            paragraph = document.add_paragraph()
            paragraph.paragraph_format.left_indent = Cm(0.75)
            paragraph.paragraph_format.first_line_indent = Cm(-0.75)
            paragraph.paragraph_format.space_after = Pt(2)
            prefix = paragraph.add_run(f"{numbered.group(1)}.\t")
            prefix.font.name = "Segoe UI"
            prefix.font.size = Pt(10)
            prefix.font.color.rgb = BURGUNDY
            prefix.bold = True
            add_inline(paragraph, numbered.group(2))
            continue

        if line.strip().startswith(">"):
            flush_paragraph()
            paragraph = document.add_paragraph(style="Intense Quote")
            add_inline(paragraph, line.strip().lstrip("> ").strip())
            continue

        if not line.strip():
            flush_paragraph()
            continue

        paragraph_buffer.append(line)

    flush_paragraph()
    flush_table()
    if code_buffer:
        add_code_block(document, code_buffer)

    document.save(DOCX_OUT)
    print(f"wrote {DOCX_OUT}")


def main() -> None:
    md_text = SOURCE.read_text(encoding="utf-8")
    build_html(md_text)
    build_docx(md_text)


if __name__ == "__main__":
    main()
