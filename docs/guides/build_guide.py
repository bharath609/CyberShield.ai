"""Build the CyberShield AI "First 10 Minutes" guide as HTML and PDF.

Usage:
    python docs/guides/build_guide.py

Outputs (next to this script):
    CyberShield-AI-First-10-Minutes.html
    CyberShield-AI-First-10-Minutes.pdf

The PDF is rendered with Microsoft Edge in headless mode (Chromium print to
PDF). On non-Windows machines the HTML is still produced; set EDGE_PATH to a
Chromium-compatible browser to build the PDF.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import markdown

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "CyberShield-AI-First-10-Minutes.md"
HTML_OUT = ROOT / "CyberShield-AI-First-10-Minutes.html"
PDF_OUT = ROOT / "CyberShield-AI-First-10-Minutes.pdf"

EDGE_CANDIDATES = (
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
)


def build_html(md_text: str) -> None:
    # The HTML banner replaces the Markdown document title.
    lines = md_text.splitlines()
    if lines and lines[0].startswith("# "):
        lines = lines[1:]
    body = markdown.markdown(
        "\n".join(lines).lstrip(),
        extensions=["tables", "fenced_code", "sane_lists"],
    )

    template = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CyberShield AI — Your First 10 Minutes</title>
<style>
  @page {{ size: A4; margin: 16mm 15mm 15mm 15mm; }}
  * {{ box-sizing: border-box; }}
  html {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
  body {{
    margin: 0;
    font-family: 'Segoe UI', Arial, sans-serif;
    color: #241f1b;
    font-size: 9.8pt;
    line-height: 1.5;
    background: #ffffff;
  }}
  .banner {{
    padding: 11mm 10mm 9mm 10mm;
    background: #f4efe6;
    border-top: 7mm solid #8c2f3d;
    border-radius: 2mm;
    margin-bottom: 7mm;
  }}
  .banner .mark {{
    display: inline-flex; align-items: center; justify-content: center;
    width: 14mm; height: 14mm; border-radius: 2.5mm;
    background: #8c2f3d; color: #fbf8f2;
    font-weight: 800; font-size: 12pt; letter-spacing: 0.5px;
    margin-bottom: 4mm;
  }}
  .banner .kicker {{
    display: block; font-size: 7.6pt; font-weight: 700;
    letter-spacing: 2.2px; text-transform: uppercase; color: #8c2f3d;
    margin-bottom: 2mm;
  }}
  .banner h1 {{
    margin: 0 0 2.5mm 0; font-size: 25pt; line-height: 1.05;
    letter-spacing: -0.02em; color: #241f1b;
  }}
  .banner .sub {{ margin: 0; color: #4a3f35; font-size: 10.5pt; }}
  .banner .meta {{
    margin-top: 4mm; padding-top: 3mm; border-top: 1px solid #d8cfc1;
    font-size: 8pt; color: #6b6156;
  }}
  h2 {{
    font-size: 14.5pt; color: #8c2f3d; margin: 6mm 0 2.5mm 0;
    padding-bottom: 1.2mm; border-bottom: 1px solid #d8cfc1;
    break-after: avoid; page-break-after: avoid;
  }}
  h2:first-of-type {{ margin-top: 0; }}
  h3 {{
    font-size: 10.8pt; color: #241f1b; margin: 4mm 0 1.5mm 0;
    break-after: avoid; page-break-after: avoid;
  }}
  h1 {{ display: none; }}
  p {{ margin: 0 0 2.5mm 0; }}
  ul, ol {{ margin: 0 0 3mm 0; padding-left: 5.5mm; }}
  li {{ margin-bottom: 1mm; }}
  strong {{ color: #1d1915; }}
  a {{ color: #8c2f3d; text-decoration: none; word-break: break-word; }}
  hr {{ border: 0; border-top: 1px solid #d8cfc1; margin: 5mm 0; }}
  blockquote {{
    margin: 3mm 0 4mm 0; padding: 3mm 4mm;
    background: #f7f2ea; border-left: 3px solid #8c2f3d;
    color: #3a312a; font-size: 9.4pt; break-inside: avoid;
  }}
  blockquote p {{ margin: 0; }}
  table {{
    width: 100%; border-collapse: collapse; margin: 2.5mm 0 4.5mm 0;
    font-size: 8.3pt; line-height: 1.38; break-inside: avoid;
  }}
  thead {{ display: table-header-group; }}
  tr {{ break-inside: avoid; }}
  th {{
    background: #8c2f3d; color: #fbf8f2; text-align: left;
    font-weight: 650; padding: 2mm 2.2mm; border: 1px solid #7a2834;
  }}
  td {{
    padding: 1.7mm 2.2mm; border: 1px solid #d8cfc1; vertical-align: top;
  }}
  tbody tr:nth-child(even) td {{ background: #faf6ef; }}
  code {{
    font-family: Consolas, 'Courier New', monospace; font-size: 0.9em;
    background: #f1ebe1; padding: 0.2mm 1mm; border-radius: 1mm;
  }}
  pre {{
    background: #f7f2ea; border: 1px solid #d8cfc1; border-radius: 2mm;
    padding: 3mm 4mm; margin: 2.5mm 0 4mm 0;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 7.8pt; line-height: 1.4; white-space: pre-wrap;
    break-inside: avoid;
  }}
  pre code {{ background: transparent; padding: 0; font-size: 1em; }}
  .footer {{
    margin-top: 7mm; padding-top: 3mm; border-top: 1px solid #d8cfc1;
    font-size: 7.8pt; color: #6b6156;
  }}
</style>
</head>
<body>
<div class="banner">
  <div class="mark">CS</div>
  <span class="kicker">CyberShield AI · Quick Start Guide</span>
  <h1>Your First 10 Minutes</h1>
  <p class="sub">Download, run, and use CyberShield AI to triage real security events.</p>
  <div class="meta">Version 1.1.0 &nbsp;·&nbsp; Windows 10/11 x64 desktop app, source, or Docker &nbsp;·&nbsp; Local-first &amp; defensive-only</div>
</div>
{body}
<div class="footer">
  CyberShield AI &nbsp;·&nbsp; MIT License &nbsp;·&nbsp;
  github.com/bharath609/CyberShield.ai
</div>
</body>
</html>
"""
    HTML_OUT.write_text(template, encoding="utf-8")
    print(f"wrote {HTML_OUT}")


def find_edge() -> Path | None:
    env_path = os.environ.get("EDGE_PATH")
    if env_path and Path(env_path).exists():
        return Path(env_path)
    for candidate in EDGE_CANDIDATES:
        if candidate.exists():
            return candidate
    return None


def build_pdf() -> bool:
    edge = find_edge()
    if edge is None:
        print(
            "Microsoft Edge was not found; open the HTML file in a browser and "
            "use Print → Save as PDF (or set EDGE_PATH).",
            file=sys.stderr,
        )
        return False
    if PDF_OUT.exists():
        PDF_OUT.unlink()
    command = [
        str(edge),
        "--headless=new",
        "--disable-gpu",
        "--no-pdf-header-footer",
        "--run-all-compositor-stages-before-draw",
        f"--print-to-pdf={PDF_OUT}",
        HTML_OUT.resolve().as_uri(),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if not PDF_OUT.exists() or PDF_OUT.stat().st_size == 0:
        print(
            "Edge did not produce the PDF:\n"
            + (completed.stderr or completed.stdout or "").strip(),
            file=sys.stderr,
        )
        return False
    print(f"wrote {PDF_OUT} ({PDF_OUT.stat().st_size // 1024} KB)")
    return True


def main() -> int:
    md_text = SOURCE.read_text(encoding="utf-8")
    build_html(md_text)
    return 0 if build_pdf() else 1


if __name__ == "__main__":
    raise SystemExit(main())
