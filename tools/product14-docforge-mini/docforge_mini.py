#!/usr/bin/env python3
"""
DocForge Mini — Free EPUB 3.0 Preflight & KDP $0.15/MB Delivery Fee CLI (Product14)
Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)

Zero-dependency Python 3.9+ CLI:
  1. EPUB 3.0 Preflight Validator (ZIP CRC integrity, uncompressed first-entry mimetype,
     META-INF/container.xml, OEBPS/content.opf version 3.0, nav.xhtml, XML well-formedness).
  2. Amazon KDP $0.15/MB Delivery Fee & 70% vs 35% Royalty Margin Calculator.
  3. One-command --demo mode with optional zero-external-link HTML preflight report.

Upgrade to DocForge Pro (LS-15, $79) or Markdown-to-EPUB3 QA Studio (LS-04, $79)
at https://laabe-studio.pages.dev/ for full multi-format compilation (EPUB 3.0 +
Offline HTML5 + Vector PDF 1.4 with /Outlines + 6-channel royalty audits).
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

VERSION = "1.0.0"
KDP_RATE_PER_MB = 0.15


def preflight_epub3(epub_path: Path) -> Dict[str, Any]:
    """Run EPUB 3.0 mimetype, container.xml, content.opf, and ZIP integrity preflight checks."""
    epub_path = Path(epub_path)
    errors: List[str] = []
    warnings: List[str] = []
    checks: Dict[str, bool] = {
        "file_exists": epub_path.exists(),
        "zip_integrity": False,
        "mimetype_first_uncompressed": False,
        "container_xml_valid": False,
        "opf_present_and_valid": False,
        "epub3_nav_declared": False,
        "xml_well_formed": False,
    }
    metadata: Dict[str, str] = {}

    if not epub_path.exists():
        errors.append(f"EPUB file not found: {epub_path}")
        return {"passed": False, "file_size_bytes": 0, "checks": checks, "metadata": metadata, "errors": errors, "warnings": warnings}

    size_bytes = epub_path.stat().st_size
    try:
        with zipfile.ZipFile(epub_path, "r") as zf:
            bad = zf.testzip()
            checks["zip_integrity"] = bad is None
            if bad is not None:
                errors.append(f"Corrupted ZIP member detected: {bad}")

            infos = zf.infolist()
            names = [i.filename for i in infos]
            if not infos:
                errors.append("EPUB ZIP archive is empty.")
                return {"passed": False, "file_size_bytes": size_bytes, "checks": checks, "metadata": metadata, "errors": errors, "warnings": warnings}

            first = infos[0]
            mime_ok = (
                first.filename == "mimetype"
                and first.compress_type == zipfile.ZIP_STORED
                and zf.read("mimetype") == b"application/epub+zip"
            )
            checks["mimetype_first_uncompressed"] = mime_ok
            if not mime_ok:
                errors.append("Entry 0 must be uncompressed (ZIP_STORED) 'mimetype' with exact content 'application/epub+zip'.")

            opf_path = "OEBPS/content.opf"
            if "META-INF/container.xml" not in names:
                errors.append("Missing META-INF/container.xml")
            else:
                try:
                    c_root = ET.fromstring(zf.read("META-INF/container.xml"))
                    rf = c_root.find(".//{urn:oasis:names:tc:opendocument:xmlns:container}rootfile")
                    if rf is not None and rf.attrib.get("full-path"):
                        opf_path = rf.attrib["full-path"]
                        checks["container_xml_valid"] = True
                    else:
                        errors.append("META-INF/container.xml missing <rootfile full-path='...'>")
                except ET.ParseError as exc:
                    errors.append(f"Malformed META-INF/container.xml: {exc}")

            if opf_path not in names:
                errors.append(f"Missing OPF package file: {opf_path}")
            else:
                try:
                    opf_root = ET.fromstring(zf.read(opf_path))
                    opf_dir = os.path.dirname(opf_path)
                    ns_dc = "{http://purl.org/dc/elements/1.1/}"
                    ns_opf = "{http://www.idpf.org/2007/opf}"

                    ver = opf_root.attrib.get("version", "")
                    metadata["opf_version"] = ver
                    title_el = opf_root.find(f".//{ns_dc}title")
                    lang_el = opf_root.find(f".//{ns_dc}language")
                    id_el = opf_root.find(f".//{ns_dc}identifier")

                    if title_el is not None and title_el.text:
                        metadata["title"] = title_el.text.strip()
                    else:
                        errors.append("Missing <dc:title> in OPF metadata.")
                    if lang_el is not None and lang_el.text:
                        metadata["language"] = lang_el.text.strip()
                    else:
                        errors.append("Missing <dc:language> in OPF metadata.")
                    if id_el is not None and id_el.text:
                        metadata["identifier"] = id_el.text.strip()
                    else:
                        errors.append("Missing <dc:identifier> in OPF metadata.")

                    if not ver.startswith("3."):
                        warnings.append(f"OPF version is '{ver}', expected '3.0' for EPUB 3.")

                    nav_declared = False
                    for item in opf_root.findall(f".//{ns_opf}manifest/{ns_opf}item"):
                        href = item.attrib.get("href", "")
                        full_href = f"{opf_dir}/{href}" if opf_dir else href
                        if full_href not in names:
                            errors.append(f"OPF manifest file missing from ZIP: {full_href}")
                        if "nav" in item.attrib.get("properties", "").split():
                            nav_declared = True

                    checks["epub3_nav_declared"] = nav_declared
                    if not nav_declared:
                        errors.append("EPUB 3.0 manifest missing navigation item with properties='nav'.")

                    checks["opf_present_and_valid"] = len(errors) == 0 or (
                        bool(metadata.get("title")) and bool(metadata.get("language")) and bool(metadata.get("identifier"))
                    )
                except ET.ParseError as exc:
                    errors.append(f"Malformed OPF XML ({opf_path}): {exc}")

            xml_ok = True
            for member in names:
                if member.endswith((".xml", ".xhtml", ".opf", ".ncx")):
                    try:
                        ET.fromstring(zf.read(member))
                    except ET.ParseError as exc:
                        xml_ok = False
                        errors.append(f"XML parse error in {member}: {exc}")
            checks["xml_well_formed"] = xml_ok

    except zipfile.BadZipFile:
        errors.append("File is not a valid ZIP/EPUB archive.")

    return {
        "passed": len(errors) == 0,
        "epub_path": str(epub_path),
        "file_size_bytes": size_bytes,
        "file_size_mb": round(size_bytes / (1024.0 * 1024.0), 4),
        "checks": checks,
        "metadata": metadata,
        "errors": errors,
        "warnings": warnings,
    }


def calculate_kdp_delivery_fee(size_bytes: int, list_price_usd: float) -> Dict[str, Any]:
    """Calculate Amazon KDP $0.15/MB delivery cost and compare 70% vs 35% royalty tiers."""
    if size_bytes < 0:
        raise ValueError("size_bytes must be >= 0")
    if list_price_usd <= 0:
        raise ValueError("list_price_usd must be > 0")

    size_mb = size_bytes / (1024.0 * 1024.0)
    delivery_fee = round(size_mb * KDP_RATE_PER_MB, 4)
    eligible_70 = 2.99 <= list_price_usd <= 9.99
    net_70 = round(max(0.0, (list_price_usd - delivery_fee) * 0.70), 4) if eligible_70 else 0.0
    net_35 = round(list_price_usd * 0.35, 4)
    recommended = "70%" if (eligible_70 and net_70 >= net_35) else "35%"
    best_net = net_70 if recommended == "70%" else net_35

    return {
        "size_bytes": size_bytes,
        "size_mb": round(size_mb, 4),
        "list_price_usd": round(list_price_usd, 2),
        "kdp_rate_per_mb_usd": KDP_RATE_PER_MB,
        "kdp_delivery_fee_usd": delivery_fee,
        "kdp_70_eligible": eligible_70,
        "kdp_70_net_usd": net_70,
        "kdp_35_net_usd": net_35,
        "recommended_tier": recommended,
        "best_net_royalty_usd": best_net,
        "breakeven_price_usd": round(max(2.99, 2.0 * delivery_fee), 2),
    }


def create_demo_epub3(target_path: Path) -> Path:
    """Generate a valid minimal EPUB 3.0 sample file for --demo verification."""
    target_path = Path(target_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target_path, "w") as zf:
        mi = zipfile.ZipInfo("mimetype")
        mi.compress_type = zipfile.ZIP_STORED
        zf.writestr(mi, b"application/epub+zip", compress_type=zipfile.ZIP_STORED)
        zf.writestr(
            "META-INF/container.xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
                '<rootfiles><rootfile full-path="OEBPS/content.opf" '
                'media-type="application/oebps-package+xml"/></rootfiles></container>\n'
            ).encode("utf-8"),
            zipfile.ZIP_DEFLATED,
        )
        zf.writestr(
            "OEBPS/content.opf",
            (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">'
                '<metadata xmlns:dc="http://purl.org/dc/elements/1.1/">'
                '<dc:identifier id="uid">urn:uuid:docforge-mini-demo-001</dc:identifier>'
                "<dc:title>DocForge Mini Demo EPUB3</dc:title>"
                "<dc:language>en-US</dc:language>"
                "</metadata>"
                "<manifest>"
                '<item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>'
                '<item id="ch1" href="ch01.xhtml" media-type="application/xhtml+xml"/>'
                "</manifest>"
                '<spine><itemref idref="ch1"/></spine>'
                "</package>\n"
            ).encode("utf-8"),
            zipfile.ZIP_DEFLATED,
        )
        zf.writestr(
            "OEBPS/nav.xhtml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">'
                "<head><title>TOC</title></head>"
                '<body><nav epub:type="toc"><ol><li><a href="ch01.xhtml">Chapter 1</a></li></ol></nav></body></html>\n'
            ).encode("utf-8"),
            zipfile.ZIP_DEFLATED,
        )
        zf.writestr(
            "OEBPS/ch01.xhtml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Chapter 1</title></head>'
                "<body><h1>Chapter 1</h1><p>Verified with DocForge Mini EPUB 3.0 Preflight.</p></body></html>\n"
            ).encode("utf-8"),
            zipfile.ZIP_DEFLATED,
        )
    return target_path


def write_preflight_html(preflight: Dict[str, Any], kdp: Dict[str, Any], output_path: Path) -> Path:
    """Write a clean zero-external-link HTML preflight & KDP fee summary report."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    status_txt = "PASS" if preflight["passed"] else "FAIL"
    status_cls = "ok" if preflight["passed"] else "fail"
    rows = "".join(
        f"<tr><td><code>{html.escape(k, quote=False)}</code></td>"
        f'<td><span class="pill {"ok" if v else "fail"}">{"PASS" if v else "FAIL"}</span></td></tr>'
        for k, v in preflight["checks"].items()
    )
    err_html = ""
    if preflight["errors"]:
        err_items = "".join(f"<li>{html.escape(e, quote=False)}</li>" for e in preflight["errors"])
        err_html = f'<div class="box err"><strong>Preflight Errors</strong><ul>{err_items}</ul></div>'

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DocForge Mini — EPUB3 Preflight &amp; KDP Fee Report</title>
  <style>
    body {{ margin: 0; padding: 28px; background: #0f172a; color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }}
    .wrap {{ max-width: 820px; margin: 0 auto; }}
    h1 {{ margin: 0 0 8px 0; font-size: 22px; }}
    .sub {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }}
    .lbl {{ font-size: 11px; text-transform: uppercase; color: #94a3b8; }}
    .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
    .panel {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; margin-bottom: 18px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ border-bottom: 1px solid #334155; padding: 8px; text-align: left; }}
    .pill {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
    .pill.ok {{ background: #052e16; color: #4ade80; }}
    .pill.fail {{ background: #450a0a; color: #f87171; }}
    .box.err {{ background: #450a0a; border: 1px solid #991b1b; border-radius: 8px; padding: 12px 16px; margin-bottom: 18px; }}
    .upgrade {{ background: #172554; border: 1px solid #1d4ed8; border-radius: 10px; padding: 14px 18px; font-size: 13px; color: #dbeafe; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>DocForge Mini — EPUB 3.0 Preflight &amp; KDP Fee Report <span class="pill {status_cls}">{status_txt}</span></h1>
    <div class="sub">Zero-External-Link Offline Report · DocForge Mini v{VERSION}</div>
    <div class="grid">
      <div class="card"><div class="lbl">EPUB Size</div><div class="val">{kdp['size_mb']:.4f} MB</div></div>
      <div class="card"><div class="lbl">KDP $0.15/MB Fee</div><div class="val">${kdp['kdp_delivery_fee_usd']:.4f}</div></div>
      <div class="card"><div class="lbl">Recommended KDP Tier</div><div class="val">{kdp['recommended_tier']} (${kdp['best_net_royalty_usd']:.2f})</div></div>
      <div class="card"><div class="lbl">List Price</div><div class="val">${kdp['list_price_usd']:.2f}</div></div>
    </div>
    {err_html}
    <div class="panel">
      <h2 style="margin-top:0;font-size:15px;">EPUB 3.0 Structural Checks</h2>
      <table><thead><tr><th>Check</th><th>Status</th></tr></thead><tbody>{rows}</tbody></table>
    </div>
    <div class="upgrade">
      <strong>Need Full Markdown -> EPUB 3.0 + Offline HTML5 + Vector PDF 1.4 Compilation?</strong><br />
      Upgrade to <strong>DocForge Pro (LS-15, $79)</strong> or <strong>Markdown to EPUB3 QA Studio (LS-04, $79)</strong> at Laabe Studio.
    </div>
  </div>
</body>
</html>
"""
    output_path.write_text(doc, encoding="utf-8")
    return output_path


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="docforge_mini.py",
        description="DocForge Mini — Free EPUB 3.0 Preflight & KDP $0.15/MB Delivery Fee CLI",
    )
    parser.add_argument("--version", action="version", version=f"DocForge Mini {VERSION}")
    parser.add_argument("--demo", action="store_true", help="Run an offline demo preflight + KDP calculation")
    parser.add_argument("--epub", type=Path, default=None, help="Path to an .epub file to preflight & audit")
    parser.add_argument("--size-mb", type=float, default=None, help="Manual file size in MB for quick KDP fee calculation")
    parser.add_argument("--price", type=float, default=9.99, help="List price in USD (default: 9.99)")
    parser.add_argument("--html-report", type=Path, default=None, help="Optional path to export zero-external-link HTML report")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.demo:
            with tempfile.TemporaryDirectory() as td:
                demo_epub = create_demo_epub3(Path(td) / "demo_book.epub")
                pf = preflight_epub3(demo_epub)
                kdp = calculate_kdp_delivery_fee(pf["file_size_bytes"], args.price)
                if args.html_report:
                    write_preflight_html(pf, kdp, args.html_report)
                print(json.dumps({"mode": "demo", "preflight": pf, "kdp_audit": kdp}, indent=2))
                return 0 if pf["passed"] else 2

        if args.epub is not None:
            pf = preflight_epub3(args.epub)
            kdp = calculate_kdp_delivery_fee(pf["file_size_bytes"], args.price)
            if args.html_report:
                write_preflight_html(pf, kdp, args.html_report)
            print(json.dumps({"preflight": pf, "kdp_audit": kdp}, indent=2))
            return 0 if pf["passed"] else 2

        if args.size_mb is not None:
            size_bytes = int(round(args.size_mb * 1024 * 1024))
            kdp = calculate_kdp_delivery_fee(size_bytes, args.price)
            print(json.dumps({"kdp_audit": kdp}, indent=2))
            return 0

        parser.print_help()
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
