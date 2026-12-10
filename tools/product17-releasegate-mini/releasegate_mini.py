#!/usr/bin/env python3
"""ReleaseGate Mini — Free Offline ZIP Integrity, SHA-256 Manifest & Mirror Diff CLI.

SKU: Product 17 ($0+ PWYW Free Lead Magnet)
Brand: Laabe Studio (QuanTong Master Inc)
Storefront: https://laabe-studio.pages.dev/ | Free Tools: https://laabe-studio.pages.dev/tools/
Pro Upgrade: ReleaseGate Pro (LS-21, $79) & Enterprise Vault (LS-20, $199)
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence
import zipfile

VERSION = "1.0.0"

JUNK_NAMES = {".ds_store", "thumbs.db", "desktop.ini"}
JUNK_SUFFIXES = (".pyc", ".pyo", ".swp", ".tmp", ".bak")
JUNK_FRAGMENTS = ("__macosx/", "__pycache__/")


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def sha256_file(path: Path, chunk_size: int = 65536) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def collect_regular_files(root: Path) -> List[Path]:
    root = root.resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {root}")
    found: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in ("__pycache__", ".git"))
        cur = Path(dirpath)
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")) or fname == ".DS_Store":
                continue
            fp = cur / fname
            if fp.is_file() and not fp.is_symlink():
                found.append(fp)
    found.sort(key=lambda p: p.relative_to(root).as_posix())
    return found


def build_sha256_manifest(directory: Path) -> Dict[str, Any]:
    root = directory.resolve()
    files = collect_regular_files(root)
    entries: List[Dict[str, Any]] = []
    total_bytes = 0
    for fp in files:
        rel = fp.relative_to(root).as_posix()
        size = fp.stat().st_size
        digest = sha256_file(fp)
        total_bytes += size
        entries.append({"path": rel, "sha256": digest, "bytes": size})
    manifest_text = "\n".join(f"{e['sha256']}  {e['path']}" for e in entries)
    if manifest_text:
        manifest_text += "\n"
    fingerprint = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()
    return {
        "root": str(root),
        "file_count": len(entries),
        "total_bytes": total_bytes,
        "bundle_fingerprint": fingerprint,
        "entries": entries,
        "manifest_text": manifest_text,
    }


def check_zip_health(zip_path: Path) -> Dict[str, Any]:
    zp = zip_path.resolve()
    if not zp.is_file():
        raise FileNotFoundError(f"ZIP file not found: {zp}")
    issues: List[str] = []
    file_count = 0
    total_uncompressed = 0
    total_compressed = 0
    crc_ok = True
    zip_sha = sha256_file(zp)

    try:
        with zipfile.ZipFile(zp, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                crc_ok = False
                issues.append(f"CRC_FAIL:{bad}")
            infos = zf.infolist()
            if not infos:
                issues.append("EMPTY_ARCHIVE")
            for info in infos:
                norm = info.filename.replace("\\", "/")
                low = norm.lower()
                base = norm.rstrip("/").split("/")[-1].lower() if norm.rstrip("/") else ""
                if norm.startswith("/") or ".." in Path(norm).parts:
                    issues.append(f"PATH_TRAVERSAL:{norm}")
                if any(frag in low for frag in JUNK_FRAGMENTS):
                    issues.append(f"JUNK_DIR:{norm}")
                if not info.is_dir():
                    file_count += 1
                    total_uncompressed += info.file_size
                    total_compressed += info.compress_size
                    if base in JUNK_NAMES:
                        issues.append(f"OS_TEMP:{norm}")
                    if any(low.endswith(sfx) for sfx in JUNK_SUFFIXES):
                        issues.append(f"FORBIDDEN_SUFFIX:{norm}")
    except zipfile.BadZipFile as exc:
        crc_ok = False
        issues.append(f"INVALID_ZIP:{exc}")

    return {
        "zip_path": str(zp),
        "zip_sha256": zip_sha,
        "zip_bytes": zp.stat().st_size,
        "file_count": file_count,
        "total_uncompressed_bytes": total_uncompressed,
        "total_compressed_bytes": total_compressed,
        "crc_ok": crc_ok,
        "passed": crc_ok and len(issues) == 0,
        "issues": issues,
    }


def diff_directories(dir_a: Path, dir_b: Path) -> Dict[str, Any]:
    ra = dir_a.resolve()
    rb = dir_b.resolve()
    map_a = {p.relative_to(ra).as_posix(): p for p in collect_regular_files(ra)}
    map_b = {p.relative_to(rb).as_posix(): p for p in collect_regular_files(rb)}
    all_keys = sorted(set(map_a.keys()) | set(map_b.keys()))

    identical: List[str] = []
    only_a: List[str] = []
    only_b: List[str] = []
    mismatched: List[str] = []

    for rel in all_keys:
        pa, pb = map_a.get(rel), map_b.get(rel)
        if pa and not pb:
            only_a.append(rel)
        elif pb and not pa:
            only_b.append(rel)
        else:
            assert pa is not None and pb is not None
            if sha256_file(pa) == sha256_file(pb):
                identical.append(rel)
            else:
                mismatched.append(rel)

    passed = not only_a and not only_b and not mismatched
    pct = round((len(identical) / len(all_keys) * 100.0) if all_keys else 100.0, 2)
    return {
        "dir_a": str(ra),
        "dir_b": str(rb),
        "passed": passed,
        "total_union_files": len(all_keys),
        "identical_count": len(identical),
        "consistency_pct": pct,
        "only_in_a": only_a,
        "only_in_b": only_b,
        "mismatched": mismatched,
    }


def render_markdown_summary(report: Dict[str, Any]) -> str:
    lines = [
        "# ReleaseGate Mini — Offline Release Check Summary",
        "",
        f"- **Generated (UTC)**: `{report['timestamp_utc']}`",
        f"- **Overall Status**: `{'PASS' if report['passed'] else 'FAIL'}`",
        "",
    ]
    if report.get("manifest"):
        m = report["manifest"]
        lines.append("## SHA-256 Manifest")
        lines.append(f"- Files: `{m['file_count']}` (`{m['total_bytes']:,}` bytes)")
        lines.append(f"- Bundle Fingerprint: `{m['bundle_fingerprint']}`")
        lines.append("")
    if report.get("zip_health"):
        z = report["zip_health"]
        lines.append("## ZIP Integrity Check")
        lines.append(f"- Status: `{'PASS' if z['passed'] else 'FAIL'}` · CRC OK: `{z['crc_ok']}` · Files: `{z['file_count']}`")
        lines.append(f"- ZIP SHA-256: `{z['zip_sha256']}`")
        if z["issues"]:
            lines.append(f"- Issues: `{', '.join(z['issues'])}`")
        lines.append("")
    if report.get("mirror_diff"):
        d = report["mirror_diff"]
        lines.append("## Dual-Directory Mirror Diff")
        lines.append(
            f"- Status: `{'PASS' if d['passed'] else 'FAIL'}` · Identical: `{d['identical_count']}/{d['total_union_files']}` (`{d['consistency_pct']}%`)"
        )
        if d["only_in_a"] or d["only_in_b"] or d["mismatched"]:
            lines.append(
                f"- Only A: `{len(d['only_in_a'])}` · Only B: `{len(d['only_in_b'])}` · Mismatched: `{len(d['mismatched'])}`"
            )
        lines.append("")
    lines.append("---")
    lines.append(
        "*Need POSIX 0700/0600 permission locks, static compliance scanning, SQLite audit ledgers, `--strict` CI gates & dark HTML SVG certificates? Upgrade to **ReleaseGate Pro (LS-21)** at https://laabe-studio.pages.dev/*"
    )
    return "\n".join(lines) + "\n"


def run_demo() -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rg_mini_demo_") as tmp:
        base = Path(tmp).resolve()
        dir_a = base / "release_a"
        dir_b = base / "release_b"
        dir_a.mkdir()
        dir_b.mkdir()
        for fname, body in (
            ("cli.py", "print('hello releasegate mini')\n"),
            ("README.md", "# Demo Package\n"),
        ):
            (dir_a / fname).write_text(body, encoding="utf-8")
            shutil.copy2(dir_a / fname, dir_b / fname)

        zp = base / "demo_package.zip"
        with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fp in collect_regular_files(dir_a):
                zf.write(fp, arcname=fp.relative_to(dir_a).as_posix())

        manifest = build_sha256_manifest(dir_a)
        zip_health = check_zip_health(zp)
        mirror_diff = diff_directories(dir_a, dir_b)
        return {
            "tool": f"ReleaseGate Mini v{VERSION}",
            "mode": "demo",
            "timestamp_utc": utc_now_iso(),
            "passed": zip_health["passed"] and mirror_diff["passed"],
            "manifest": manifest,
            "zip_health": zip_health,
            "mirror_diff": mirror_diff,
        }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="releasegate_mini.py",
        description="ReleaseGate Mini — Free Offline ZIP Integrity, SHA-256 Manifest & Dual-Directory Diff CLI.",
    )
    parser.add_argument("--version", action="version", version=f"ReleaseGate Mini {VERSION}")
    parser.add_argument("--demo", action="store_true", help="Run zero-config built-in offline demo.")
    parser.add_argument("--zip", dest="zip_path", type=Path, help="Inspect ZIP archive CRC & junk-file hygiene.")
    parser.add_argument("--manifest-dir", type=Path, help="Generate SHA-256 manifest for a directory.")
    parser.add_argument("--out-sums", type=Path, help="Write SHA256SUMS.txt file (used with --manifest-dir or --demo).")
    parser.add_argument("--compare", nargs=2, metavar=("DIR_A", "DIR_B"), type=Path, help="Compare two directories via SHA-256.")
    parser.add_argument("--out-json", type=Path, help="Write JSON summary report.")
    parser.add_argument("--out-md", type=Path, help="Write Markdown summary report.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.demo:
            report = run_demo()
        else:
            if not args.zip_path and not args.manifest_dir and not args.compare:
                parser.print_help()
                return 1
            manifest = build_sha256_manifest(args.manifest_dir) if args.manifest_dir else None
            zip_health = check_zip_health(args.zip_path) if args.zip_path else None
            mirror_diff = diff_directories(args.compare[0], args.compare[1]) if args.compare else None

            checks_ok = True
            if zip_health is not None and not zip_health["passed"]:
                checks_ok = False
            if mirror_diff is not None and not mirror_diff["passed"]:
                checks_ok = False
            report = {
                "tool": f"ReleaseGate Mini v{VERSION}",
                "mode": "audit",
                "timestamp_utc": utc_now_iso(),
                "passed": checks_ok,
                "manifest": manifest,
                "zip_health": zip_health,
                "mirror_diff": mirror_diff,
            }

        if args.out_sums and report.get("manifest"):
            args.out_sums.parent.mkdir(parents=True, exist_ok=True)
            args.out_sums.write_text(report["manifest"]["manifest_text"], encoding="utf-8")
        if args.out_json:
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            args.out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        if args.out_md:
            args.out_md.parent.mkdir(parents=True, exist_ok=True)
            args.out_md.write_text(render_markdown_summary(report), encoding="utf-8")

        status = "PASS" if report["passed"] else "FAIL"
        print(f"[ReleaseGate Mini] status={status} mode={report['mode']}")
        return 0 if report["passed"] else 2

    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
