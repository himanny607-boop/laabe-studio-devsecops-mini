#!/usr/bin/env python3
"""SitePulse Mini — Free Offline Static HTML Meta/OG/JSON-LD & Broken-Link Auditor CLI.

SKU: Product20 (Free $0+ PWYW Lead Magnet) | Brand: Laabe Studio (QuanTong Master Inc)
Storefront: https://laabe-studio.pages.dev/ | Free Tools: https://laabe-studio.pages.dev/tools/
Runtime: Pure Python 3.9+ Standard Library (zero third-party dependencies, 100% offline).

Upgrade to SitePulse Pro (LS-27, $89) for sitemap.xml/robots.txt generation & verification,
orphan page graph analysis, zero-CDN & leakage hygiene audits, and dark HTML5 + SVG dashboards.
"""

from __future__ import annotations

import argparse
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import posixpath
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote, urlparse

__version__ = "1.0.0"
SKU_CODE = "Product20"
STOREFRONT_URL = "https://laabe-studio.pages.dev/"
TOOLS_URL = "https://laabe-studio.pages.dev/tools/"
HTML_EXTS = {".html", ".htm"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv"}


class MiniHTMLParser(HTMLParser):
    """Lightweight stdlib HTML parser for Meta, Open Graph, JSON-LD, links & anchors."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: str = ""
        self.meta_description: str = ""
        self.canonical: str = ""
        self.og: Dict[str, str] = {}
        self.json_ld_raw: List[str] = []
        self.h1_count: int = 0
        self.links: List[str] = []
        self.anchors: Set[str] = set()
        self.images_missing_alt: int = 0

        self._in_title = False
        self._title_buf: List[str] = []
        self._in_json_ld = False
        self._ld_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if amap.get("id", "").strip():
            self.anchors.add(amap["id"].strip())

        if t == "title":
            self._in_title = True
            self._title_buf = []
        elif t == "meta":
            name = amap.get("name", "").strip().lower()
            prop = amap.get("property", "").strip().lower()
            content = amap.get("content", "").strip()
            if name == "description" and content and not self.meta_description:
                self.meta_description = content
            if prop.startswith("og:") and content:
                self.og[prop] = content
        elif t == "link":
            rels = set(amap.get("rel", "").lower().split())
            if "canonical" in rels and amap.get("href", "").strip():
                self.canonical = amap["href"].strip()
        elif t == "script":
            if amap.get("type", "").strip().lower() == "application/ld+json":
                self._in_json_ld = True
                self._ld_buf = []
        elif t == "h1":
            self.h1_count += 1
        elif t == "a":
            if amap.get("name", "").strip():
                self.anchors.add(amap["name"].strip())
            if "href" in amap:
                self.links.append(amap["href"].strip())
        elif t == "img":
            if "alt" not in amap:
                self.images_missing_alt += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title" and self._in_title:
            self._in_title = False
            if not self.title:
                self.title = " ".join("".join(self._title_buf).split())
        elif t == "script" and self._in_json_ld:
            self._in_json_ld = False
            self.json_ld_raw.append("".join(self._ld_buf).strip())

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_buf.append(data)
        if self._in_json_ld:
            self._ld_buf.append(data)


def _discover_html(target: Path) -> Tuple[Path, List[Path]]:
    resolved = target.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Target path not found: {target}")
    if resolved.is_file():
        return resolved.parent, [resolved]
    pages: List[Path] = []
    for cur_root, dirnames, filenames in os.walk(resolved):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            p = Path(cur_root) / fname
            if p.suffix.lower() in HTML_EXTS:
                pages.append(p)
    return resolved, pages


def _resolve_link(site_root: Path, src_rel: str, href: str) -> Tuple[str, Optional[Path], Optional[str], Optional[str]]:
    ref = href.strip()
    if not ref:
        return ("skip", None, None, None)
    low = ref.lower()
    if low.startswith(("mailto:", "tel:", "javascript:", "data:")):
        return ("skip", None, None, None)
    if low.startswith(("http://", "https://", "//")):
        return ("external", None, None, None)

    parsed = urlparse(ref)
    frag = unquote(parsed.fragment) if parsed.fragment else None
    path_part = unquote(parsed.path)

    if not path_part and frag is not None:
        return ("internal", (site_root / src_rel).resolve(), frag, None)

    if path_part.startswith("/"):
        norm = posixpath.normpath(path_part.lstrip("/"))
        if norm == ".":
            norm = ""
    else:
        base_dir = posixpath.dirname(src_rel)
        joined = posixpath.join(base_dir, path_part) if base_dir else path_part
        norm = posixpath.normpath(joined)

    if norm.startswith("..") or norm == "..":
        return ("broken", None, frag, f"Path escapes site root: {href}")

    cand = (site_root / norm).resolve()
    try:
        cand.relative_to(site_root.resolve())
    except ValueError:
        return ("broken", None, frag, f"Path escapes site root: {href}")

    if cand.is_file():
        return ("internal", cand, frag, None)
    if cand.is_dir():
        for idx in ("index.html", "index.htm"):
            if (cand / idx).is_file():
                return ("internal", cand / idx, frag, None)
        return ("broken", None, frag, f"Directory missing index.html: {href}")
    if not cand.suffix:
        for alt in (cand.with_suffix(".html"), cand.with_suffix(".htm"), cand / "index.html"):
            if alt.is_file():
                return ("internal", alt, frag, None)
    return ("broken", None, frag, f"Target not found: {href}")


def audit_site(target: Path) -> Dict[str, Any]:
    site_root, html_files = _discover_html(target)
    parsed_pages: List[Dict[str, Any]] = []
    anchors_by_rel: Dict[str, Set[str]] = {}

    for path in html_files:
        rel = path.relative_to(site_root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        parser = MiniHTMLParser()
        parser.feed(text)
        parser.close()

        ld_types: List[str] = []
        ld_errors: List[str] = []
        for idx, raw in enumerate(parser.json_ld_raw):
            if not raw:
                ld_errors.append(f"Empty JSON-LD block #{idx + 1}")
                continue
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    if "@context" not in obj or "@type" not in obj:
                        ld_errors.append(f"JSON-LD block #{idx + 1} missing @context or @type")
                    else:
                        ld_types.append(str(obj["@type"]))
                else:
                    ld_errors.append(f"JSON-LD block #{idx + 1} is not a JSON object")
            except json.JSONDecodeError as exc:
                ld_errors.append(f"Invalid JSON-LD block #{idx + 1}: {exc.msg}")

        score = 100
        issues: List[Dict[str, str]] = []

        def add_issue(sev: str, code: str, msg: str, pts: int) -> None:
            nonlocal score
            score = max(0, score - pts)
            issues.append({"severity": sev, "code": code, "message": msg})

        if not parser.title:
            add_issue("ERROR", "missing_title", "Missing <title> tag", 20)
        if not parser.meta_description:
            add_issue("ERROR", "missing_meta_description", "Missing <meta name='description'>", 15)
        if not parser.canonical:
            add_issue("WARNING", "missing_canonical", "Missing <link rel='canonical'>", 8)
        missing_og = [k for k in ("og:title", "og:description", "og:image") if k not in parser.og]
        if missing_og:
            add_issue("WARNING", "incomplete_open_graph", f"Missing OG tags: {', '.join(missing_og)}", 4 * len(missing_og))
        if ld_errors:
            for e in ld_errors:
                add_issue("ERROR", "invalid_json_ld", e, 12)
        elif not parser.json_ld_raw:
            add_issue("INFO", "missing_json_ld", "No JSON-LD structured data found", 6)
        if parser.h1_count == 0:
            add_issue("ERROR", "missing_h1", "Missing <h1> heading", 10)
        elif parser.h1_count > 1:
            add_issue("WARNING", "multiple_h1", f"Found {parser.h1_count} <h1> headings", 4)
        if parser.images_missing_alt > 0:
            add_issue("WARNING", "missing_img_alt", f"{parser.images_missing_alt} image(s) missing alt attribute", 5)

        anchors_by_rel[rel] = set(parser.anchors)
        parsed_pages.append({
            "rel_path": rel,
            "score": score,
            "title": parser.title,
            "has_meta_description": bool(parser.meta_description),
            "has_canonical": bool(parser.canonical),
            "og_tags": sorted(parser.og.keys()),
            "json_ld_types": ld_types,
            "error_count": sum(1 for i in issues if i["severity"] == "ERROR"),
            "issues": issues,
            "_links": parser.links,
        })

    broken_links: List[Dict[str, str]] = []
    broken_anchors: List[Dict[str, str]] = []
    checked_internal = 0
    external_count = 0

    for p in parsed_pages:
        src = p["rel_path"]
        for href in p["_links"]:
            kind, tpath, frag, reason = _resolve_link(site_root, src, href)
            if kind == "skip":
                continue
            if kind == "external":
                external_count += 1
                continue
            checked_internal += 1
            if kind == "broken" or tpath is None:
                broken_links.append({"source": src, "href": href, "reason": reason or "Broken link"})
                continue
            if frag:
                trel = tpath.relative_to(site_root).as_posix()
                if trel in anchors_by_rel and frag not in anchors_by_rel[trel]:
                    broken_anchors.append({"source": src, "href": href, "target": trel, "fragment": frag})

    clean_pages = [{k: v for k, v in p.items() if not k.startswith("_")} for p in parsed_pages]
    avg_score = round(sum(p["score"] for p in clean_pages) / len(clean_pages), 1) if clean_pages else 0.0
    total_seo_errors = sum(p["error_count"] for p in clean_pages)
    total_broken = len(broken_links) + len(broken_anchors)
    passed = bool(clean_pages) and total_seo_errors == 0 and total_broken == 0

    return {
        "tool": "SitePulse Mini",
        "sku": SKU_CODE,
        "version": __version__,
        "site_name": site_root.name,
        "pages_scanned": len(clean_pages),
        "average_seo_score": avg_score,
        "total_seo_errors": total_seo_errors,
        "internal_links_checked": checked_internal,
        "external_links_seen": external_count,
        "broken_link_count": len(broken_links),
        "broken_anchor_count": len(broken_anchors),
        "total_broken": total_broken,
        "passed": passed,
        "pages": clean_pages,
        "broken_links": broken_links,
        "broken_anchors": broken_anchors,
        "upgrade_links": {
            "storefront": STOREFRONT_URL,
            "free_tools": TOOLS_URL,
            "sitepulse_pro_ls27": "$89 one-time (adds sitemap.xml/robots.txt, CDN/leak hygiene, orphan crawl & dark SVG dashboard)",
            "agency_vault_ls28": "$249 one-time (10-seat commercial license across all 26 core Pro toolkits)",
        },
    }


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# SitePulse Mini Audit Report — `{report['site_name']}`",
        "",
        f"- **Gate Status**: `{'PASS' if report['passed'] else 'NEEDS ATTENTION'}`",
        f"- **Pages Scanned**: `{report['pages_scanned']}`",
        f"- **Average SEO Score**: `{report['average_seo_score']}/100` (`{report['total_seo_errors']}` critical errors)",
        f"- **Internal Links Checked**: `{report['internal_links_checked']}` | **Broken Links/Anchors**: `{report['total_broken']}`",
        "",
        "## Page SEO Summary",
        "| Page | Score | Title | OG Tags | JSON-LD | Issues |",
        "| :--- | :---: | :--- | :---: | :---: | :--- |",
    ]
    for p in report["pages"]:
        iss = ", ".join(i["code"] for i in p["issues"]) or "Clean"
        lines.append(
            f"| `{p['rel_path']}` | {p['score']}/100 | {p['title'] or '—'} | {len(p['og_tags'])} | {len(p['json_ld_types'])} | {iss} |"
        )
    if report["broken_links"] or report["broken_anchors"]:
        lines.append("\n## Broken Internal Links & Anchors")
        for b in report["broken_links"]:
            lines.append(f"- [LINK] `{b['source']}` -> `{b['href']}` ({b['reason']})")
        for a in report["broken_anchors"]:
            lines.append(f"- [ANCHOR] `{a['source']}` -> `{a['href']}` (missing `#{a['fragment']}` in `{a['target']}`)")
    lines.extend([
        "",
        "---",
        f"Need `sitemap.xml`/`robots.txt` validation, zero-CDN hygiene checks, and dark HTML5 + SVG dashboards? Explore **SitePulse Pro (`LS-27`, `$89`)** & **10-Seat Agency Vault (`LS-28`, `$249`)** at {STOREFRONT_URL} or try free browser utilities at {TOOLS_URL}",
    ])
    return "\n".join(lines) + "\n"


def run_demo(demo_dir: Optional[Path] = None) -> Dict[str, Any]:
    def _populate_and_run(base: Path) -> Dict[str, Any]:
        (base / "index.html").write_text(
            """<!DOCTYPE html>
<html lang="en">
<head>
  <title>SitePulse Mini Offline Demo — Fast Static Audit</title>
  <meta name="description" content="Instant offline Meta, Open Graph, JSON-LD, and internal broken-link verification.">
  <link rel="canonical" href="https://demo.example.com/">
  <meta property="og:title" content="SitePulse Mini Demo">
  <meta property="og:description" content="Zero-dependency static SEO checker.">
  <meta property="og:image" content="https://demo.example.com/cover.png">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","name":"Mini Demo"}</script>
</head>
<body>
  <h1 id="top">SitePulse Mini Demo</h1>
  <a href="/guide.html#install">Read Guide</a>
  <a href="/missing.html">Broken Page Link</a>
</body>
</html>
""",
            encoding="utf-8",
        )
        (base / "guide.html").write_text(
            """<!DOCTYPE html>
<html lang="en">
<head>
  <title>Guide</title>
</head>
<body>
  <h1 id="install">Installation</h1>
  <a href="/index.html#top">Home</a>
  <a href="/index.html#old-anchor">Broken Anchor</a>
</body>
</html>
""",
            encoding="utf-8",
        )
        rep = audit_site(base)
        rep["demo_mode"] = True
        return rep

    if demo_dir is not None:
        demo_dir.mkdir(parents=True, exist_ok=True)
        return _populate_and_run(demo_dir)
    with tempfile.TemporaryDirectory() as tmp:
        return _populate_and_run(Path(tmp))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sitepulse_mini.py",
        description="SitePulse Mini (Free $0+ PWYW) — Offline Static HTML Meta/OG/JSON-LD & Broken-Link Checker",
    )
    parser.add_argument("target", nargs="?", help="Static HTML directory or single .html file to audit")
    parser.add_argument("--demo", action="store_true", help="Run built-in self-contained offline demonstration")
    parser.add_argument("--demo-dir", help="Optional persistent directory for --demo fixtures")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    parser.add_argument("--markdown", action="store_true", help="Output Markdown report (default)")
    parser.add_argument("--out", help="Optional path to save the rendered report")
    parser.add_argument("--strict", action="store_true", help="Exit 2 if any broken links or critical SEO errors found")
    parser.add_argument("--version", action="version", version=f"SitePulse Mini {__version__} ({SKU_CODE})")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.demo and not args.target:
        parser.error("Provide a target path or pass --demo")

    try:
        if args.demo:
            report = run_demo(Path(args.demo_dir) if args.demo_dir else None)
        else:
            report = audit_site(Path(args.target))
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n" if args.json else render_markdown(report)
    if args.out:
        outp = Path(args.out)
        outp.parent.mkdir(parents=True, exist_ok=True)
        outp.write_text(rendered, encoding="utf-8")
    print(rendered, end="")

    if args.strict and not report["passed"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
