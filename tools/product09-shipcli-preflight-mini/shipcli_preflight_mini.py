#!/usr/bin/env python3
"""
ShipCLI Preflight Mini v1.0 (Free Edition) — Laabe Studio
=========================================================
Zero-dependency Python 3.9+ pre-release sanity checker.
Includes 3 high-frequency commands free forever:
  1. doctor       Environment, Python, SQLite, disk & zero-.pyc check
  2. secret-scan  Pre-commit secret, private-key, internal-path & .pyc scan
  3. zip-audit    Flat release archive CRC, Zip Slip & junk file auditor

Need all 13 DevOps/SQLite/Cloudflare Pages/Webhook commands + 24 unit tests?
Upgrade to ShipCLI Pro ($49) at https://laabe-studio.pages.dev/
"""

import sys

sys.dont_write_bytecode = True

import argparse
import datetime as _dt
import fnmatch
import json
import os
import platform
import re
import shutil
import sqlite3
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

__version__ = "1.0.0-mini"
__product__ = "ShipCLI Preflight Mini (Free)"
__upgrade_url__ = "https://laabe-studio.pages.dev/products/shipcli-pro?ref=gr-cli"
__portal_url__ = "https://laabe-studio.pages.dev/"

DEFAULT_EXCLUDES = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", ".pytest_cache"}
JUNK_ZIP_NAMES = {".ds_store", "thumbs.db", "desktop.ini"}
PLACEHOLDER_WORDS = ("example", "placeholder", "changeme", "change_me", "your_", "dummy", "sample", "xxxx", "000000")

UPGRADE_FOOTER_LINES = [
    "",
    "----------------------------------------------------------------",
    "Unlock 10 more zero-dependency commands with ShipCLI Pro ($49):",
    "  sqlite-backup · sqlite-diff · csv2json · json2csv · static-site-audit",
    "  utm-gen · changelog · hash-manifest · webhook-sim · env-check + 24 tests",
    f"  -> Upgrade at {__portal_url__}",
    f"  -> Direct Pro page: {__upgrade_url__}",
    "----------------------------------------------------------------",
]


def _utc_now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mask_secret(value: str) -> str:
    clean = value.strip()
    n = len(clean)
    if n == 0:
        return "<empty>"
    if n <= 8:
        return "***"
    return f"{clean[:3]}***{clean[-2:]} (len={n})"


def _should_skip(name: str, extra: Sequence[str]) -> bool:
    if name in DEFAULT_EXCLUDES:
        return True
    return any(fnmatch.fnmatch(name, pat) for pat in extra)


def _emit(payload: Dict[str, Any], as_json: bool, lines: Sequence[str]) -> None:
    if as_json:
        payload["upgrade_pro"] = {
            "product": "ShipCLI Pro ($49 one-time / $89 Team)",
            "portal_url": __portal_url__,
            "product_url": __upgrade_url__,
            "extra_commands": [
                "sqlite-backup", "sqlite-diff", "csv2json", "json2csv",
                "static-site-audit", "utm-gen", "changelog", "hash-manifest",
                "webhook-sim", "env-check",
            ],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for line in lines:
            print(line)
        for tip in UPGRADE_FOOTER_LINES:
            print(tip)


# ---------------------------------------------------------------------------
# 1. doctor
# ---------------------------------------------------------------------------

def cmd_doctor(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    checks: List[Dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str, required: bool = True) -> None:
        checks.append({
            "name": name,
            "status": "PASS" if ok else ("FAIL" if required else "WARN"),
            "detail": detail,
        })

    pv = sys.version_info
    add("python_version", (pv.major, pv.minor) >= (3, 9), f"{pv.major}.{pv.minor}.{pv.micro} (requires >= 3.9)")
    add("dont_write_bytecode", bool(sys.dont_write_bytecode), f"sys.dont_write_bytecode={sys.dont_write_bytecode}")
    add("sqlite_runtime", True, f"SQLite {sqlite3.sqlite_version}")

    if target.exists():
        free_mb = round(shutil.disk_usage(target).free / (1024 * 1024), 1)
        add("disk_free_space", free_mb >= args.min_free_mb, f"{free_mb} MB free (threshold >= {args.min_free_mb} MB)")
    else:
        add("target_path", False, f"path does not exist: {args.path}")

    try:
        with tempfile.TemporaryDirectory(prefix="shipcli_mini_") as td:
            p = Path(td) / "ok.txt"
            p.write_text("ok", encoding="utf-8")
            temp_ok = p.read_text(encoding="utf-8") == "ok"
    except OSError:
        temp_ok = False
    add("tempdir_writable", temp_ok, "temporary directory read/write verified" if temp_ok else "temp not writable")

    pyc_count = 0
    if target.is_dir():
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if d not in DEFAULT_EXCLUDES]
            for fn in files:
                if fn.endswith((".pyc", ".pyo")):
                    pyc_count += 1
    add("pyc_cleanliness", pyc_count == 0, f"PYC_COUNT={pyc_count}", required=bool(args.strict_pyc))

    failed = [c for c in checks if c["status"] == "FAIL"]
    ok = len(failed) == 0

    payload = {
        "command": "doctor",
        "edition": __product__,
        "version": __version__,
        "timestamp_utc": _utc_now_iso(),
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "ok": ok,
        "checks": checks,
    }
    lines = [
        f"{__product__} v{__version__} — Environment Doctor",
        f"Platform : {payload['platform']}",
        "-" * 64,
    ]
    for c in checks:
        lines.append(f"  [{c['status']}] {c['name']:<22} {c['detail']}")
    lines.append("-" * 64)
    lines.append("Result: PASS — Environment ready." if ok else f"Result: FAIL — {len(failed)} check(s) failed.")
    _emit(payload, args.json, lines)
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# 2. secret-scan
# ---------------------------------------------------------------------------

def _build_rules() -> List[Tuple[str, str, re.Pattern]]:
    return [
        ("aws_access_key", "CRITICAL", re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b")),
        ("stripe_secret_key", "CRITICAL", re.compile(r"\b(?:sk|rk)_" + r"(?:live|test)_[A-Za-z0-9]{16,}\b")),
        ("github_token", "CRITICAL", re.compile(r"\b(?:gh" + r"p|gh" + r"o|gh" + r"u|gh" + r"s)_[A-Za-z0-9]{20,}\b")),
        ("slack_token", "CRITICAL", re.compile(r"\bxox" + r"[baprs]-[A-Za-z0-9-]{16,}\b")),
        ("private_key_pem", "CRITICAL", re.compile(r"-----BEGIN " + r"(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
        ("generic_secret_assign", "HIGH", re.compile(
            r"(?i)\b(?:api_key|apikey|secret_key|access_token|db_password|password)\s*[:=]\s*['\"]([A-Za-z0-9_\-./+]{12,})['\"]"
        )),
        ("internal_mac_path", "HIGH", re.compile(r"/" + "Users/" + r"[A-Za-z0-9._-]+/")),
        ("internal_volume_path", "HIGH", re.compile(r"/" + "Volumes/" + r"[A-Za-z0-9._-]+/")),
    ]


def cmd_secret_scan(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        _emit({"command": "secret-scan", "ok": False, "error": f"Target not found: {target.name}"}, args.json, [f"[FAIL] Target not found: {target.name}"])
        return 2

    rules = _build_rules()
    findings: List[Dict[str, Any]] = []
    files_scanned = 0
    max_bytes = int(args.max_file_mb * 1024 * 1024)

    def scan_file(fpath: Path, rel: str) -> None:
        nonlocal files_scanned
        if not args.no_pyc_check and fpath.suffix.lower() in (".pyc", ".pyo"):
            findings.append({"file": rel, "line": 0, "rule": "pyc_bytecode_artifact", "severity": "HIGH", "masked_match": fpath.name})
            return
        try:
            st = fpath.stat()
            if st.st_size == 0 or st.st_size > max_bytes:
                return
            raw = fpath.read_bytes()
        except OSError:
            return
        if b"\x00" in raw[:4096]:
            return
        files_scanned += 1
        for lineno, line in enumerate(raw.decode("utf-8", errors="ignore").splitlines(), start=1):
            for rname, sev, pat in rules:
                for m in pat.finditer(line):
                    val = m.group(1) if m.lastindex else m.group(0)
                    if rname == "generic_secret_assign" and any(pw in val.lower() for pw in PLACEHOLDER_WORDS):
                        continue
                    findings.append({
                        "file": rel,
                        "line": lineno,
                        "rule": rname,
                        "severity": sev,
                        "masked_match": _mask_secret(val),
                    })

    if target.is_file():
        scan_file(target, target.name)
    else:
        for root, dirs, files in os.walk(target):
            if not args.no_pyc_check and "__pycache__" in dirs:
                rel_d = os.path.relpath(os.path.join(root, "__pycache__"), target).replace(os.sep, "/")
                findings.append({"file": rel_d, "line": 0, "rule": "pycache_directory", "severity": "HIGH", "masked_match": "__pycache__"})
            dirs[:] = sorted(d for d in dirs if not _should_skip(d, args.exclude or []))
            for fn in sorted(files):
                if _should_skip(fn, args.exclude or []):
                    continue
                fp = Path(root) / fn
                scan_file(fp, os.path.relpath(fp, target).replace(os.sep, "/"))

    ok = len(findings) == 0
    payload = {
        "command": "secret-scan",
        "edition": __product__,
        "ok": ok,
        "files_scanned": files_scanned,
        "finding_count": len(findings),
        "findings": findings,
    }
    lines = [
        f"{__product__} — Pre-Commit Secret & Hygiene Scan",
        f"  Files scanned : {files_scanned}",
        f"  Findings      : {len(findings)}",
    ]
    for f in findings[:40]:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        lines.append(f"  [{f['severity']}] {f['rule']:<22} {loc} -> {f['masked_match']}")
    lines.append("[PASS] Clean — zero secrets, local paths, or .pyc artifacts found." if ok else f"[FAIL] {len(findings)} issue(s) found.")
    _emit(payload, args.json, lines)
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# 3. zip-audit
# ---------------------------------------------------------------------------

def cmd_zip_audit(args: argparse.Namespace) -> int:
    archive = Path(args.archive)
    if not archive.is_file():
        _emit({"command": "zip-audit", "ok": False, "error": f"Archive not found: {archive.name}"}, args.json, [f"[FAIL] Archive not found: {archive.name}"])
        return 2

    errors: List[str] = []
    warnings: List[str] = []
    file_count = 0
    total_uncomp = 0
    total_comp = 0
    top_levels: Set[str] = set()
    crc_bad: Optional[str] = None
    has_root_file = False

    try:
        with zipfile.ZipFile(archive, "r") as zf:
            crc_bad = zf.testzip()
            if crc_bad is not None:
                errors.append(f"CRC integrity failure: {crc_bad}")
            infos = zf.infolist()
            if not infos:
                errors.append("ZIP archive is empty")
            for info in infos:
                norm = info.filename.replace("\\", "/")
                parts = [p for p in norm.split("/") if p]
                if parts:
                    top_levels.add(parts[0])
                if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm) or ".." in parts:
                    errors.append(f"Zip Slip / unsafe path: {info.filename}")
                low_parts = [p.lower() for p in parts]
                base = low_parts[-1] if low_parts else ""
                if (
                    "__macosx" in low_parts
                    or "__pycache__" in low_parts
                    or ".git" in low_parts
                    or base in JUNK_ZIP_NAMES
                    or base.endswith((".pyc", ".pyo"))
                    or base == ".env"
                ):
                    errors.append(f"Forbidden junk/sensitive entry: {info.filename}")
                if not info.is_dir():
                    file_count += 1
                    total_uncomp += info.file_size
                    total_comp += info.compress_size
                    if "/" not in norm.rstrip("/"):
                        has_root_file = True
                    if info.file_size == 0:
                        warnings.append(f"Zero-byte file: {info.filename}")
                    if info.file_size > 10240 and (info.file_size / max(info.compress_size, 1)) > args.max_ratio:
                        errors.append(f"Suspicious compression ratio on {info.filename}")
            if args.require_flat and not has_root_file and len(top_levels) == 1:
                errors.append(f"Archive wrapped in nested folder '{next(iter(top_levels))}/'")
    except zipfile.BadZipFile as exc:
        errors.append(f"Invalid ZIP archive: {exc}")

    ok = len(errors) == 0
    payload = {
        "command": "zip-audit",
        "edition": __product__,
        "ok": ok,
        "archive": archive.name,
        "crc_testzip": "PASS" if crc_bad is None else f"FAIL:{crc_bad}",
        "file_count": file_count,
        "total_compressed_bytes": total_comp,
        "total_uncompressed_bytes": total_uncomp,
        "errors": errors,
        "warnings": warnings,
    }
    lines = [
        f"{__product__} — Release ZIP Audit: {archive.name}",
        f"  CRC testzip() : {'PASS' if crc_bad is None else 'FAIL'}",
        f"  Files         : {file_count} ({total_comp} -> {total_uncomp} bytes)",
        f"  Errors/Warns  : {len(errors)} errors, {len(warnings)} warnings",
    ]
    for e in errors:
        lines.append(f"  [ERROR] {e}")
    for w in warnings:
        lines.append(f"  [WARN]  {w}")
    lines.append("[PASS] Release ZIP is clean and verified." if ok else "[FAIL] Release ZIP audit failed.")
    _emit(payload, args.json, lines)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="shipcli_preflight_mini.py",
        description=f"{__product__} v{__version__} — Free Zero-Dependency Pre-Release CLI by Laabe Studio",
    )
    p.add_argument("--version", action="version", version=f"{__product__} {__version__}")
    sub = p.add_subparsers(dest="subcommand", required=True)

    p_doc = sub.add_parser("doctor", help="Verify Python 3.9+, SQLite, disk space & zero-.pyc cleanliness")
    p_doc.add_argument("--path", default=".", help="Directory to check (default: .)")
    p_doc.add_argument("--min-free-mb", type=float, default=100.0, help="Min free disk MB")
    p_doc.add_argument("--strict-pyc", action="store_true", help="Fail if .pyc files exist")
    p_doc.add_argument("--json", action="store_true", help="Structured JSON output")
    p_doc.set_defaults(func=cmd_doctor)

    p_ss = sub.add_parser("secret-scan", help="Scan for leaked API keys, private keys, local paths & .pyc")
    p_ss.add_argument("target", nargs="?", default=".", help="File or folder to scan (default: .)")
    p_ss.add_argument("--exclude", action="append", default=[], help="Glob pattern to exclude")
    p_ss.add_argument("--no-pyc-check", action="store_true", help="Skip .pyc / __pycache__ checks")
    p_ss.add_argument("--max-file-mb", type=float, default=5.0, help="Max file size in MB")
    p_ss.add_argument("--json", action="store_true", help="Structured JSON output")
    p_ss.set_defaults(func=cmd_secret_scan)

    p_za = sub.add_parser("zip-audit", help="Verify ZIP CRC integrity, Zip Slip safety, flatness & zero junk")
    p_za.add_argument("archive", help="Path to .zip file")
    p_za.add_argument("--require-flat", action="store_true", help="Fail if wrapped in a single subfolder")
    p_za.add_argument("--max-ratio", type=float, default=100.0, help="Max compression ratio guard")
    p_za.add_argument("--json", action="store_true", help="Structured JSON output")
    p_za.set_defaults(func=cmd_zip_audit)

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
