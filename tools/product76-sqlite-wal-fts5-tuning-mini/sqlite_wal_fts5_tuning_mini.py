#!/usr/bin/env python3
"""SQLiteWALFTS5Tuning Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

VERSION = "1.0.0"
SEVERITY_PENALTY = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

# (rule_id, severity, title, remediation, regex)
RULES = [
    ('MSQL001', 'CRITICAL', 'PRAGMA synchronous = OFF risks DB corruption on power loss', 'Use PRAGMA synchronous = NORMAL under WAL mode.', 'PRAGMA\\s+synchronous\\s*=\\s*(?:OFF|0)\\b'),
    ('MSQL002', 'HIGH', 'Legacy journal_mode = DELETE/MEMORY disables WAL concurrency', 'Switch to PRAGMA journal_mode = WAL.', 'PRAGMA\\s+journal_mode\\s*=\\s*(?:DELETE|MEMORY|OFF)\\b'),
    ('MSQL003', 'HIGH', 'busy_timeout = 0 triggers immediate SQLITE_BUSY errors', 'Set PRAGMA busy_timeout = 5000.', 'PRAGMA\\s+busy_timeout\\s*=\\s*0\\b'),
    ('MSQL004', 'CRITICAL', 'PRAGMA foreign_keys = OFF disables relational integrity', 'Enforce PRAGMA foreign_keys = ON on every connection.', 'PRAGMA\\s+foreign_keys\\s*=\\s*(?:OFF|0)\\b'),
    ('MSQL005', 'CRITICAL', 'PRAGMA trusted_schema = ON enables trigger/view gadget risks', 'Set PRAGMA trusted_schema = OFF immediately after connect.', 'PRAGMA\\s+trusted_schema\\s*=\\s*(?:ON|1)\\b'),
    ('MSQL006', 'CRITICAL', 'Dynamic extension loading enabled (enable_load_extension(True))', 'Keep enable_load_extension(False) in production.', 'enable_load_extension\\s*\\(\\s*True\\s*\\)'),
    ('MSQL007', 'CRITICAL', 'F-string interpolation in SQLite execute() enables SQL injection', 'Use parameterized ? bindings for all dynamic inputs.', '\\.execute\\s*\\(\\s*f[\\"\']'),
    ('MSQL008', 'CRITICAL', 'Raw cp/rsync backup of live WAL SQLite database', 'Use VACUUM INTO, Online Backup API, or Litestream.', '\\b(?:cp|rsync)\\b[^\\n]{0,80}\\.(?:db|sqlite3?)\\b')
]


def scan_text(text: str, filename: str = "<input>") -> List[Dict]:
    findings: List[Dict] = []
    lines = text.splitlines()
    for rid, sev, title, rem, pat in RULES:
        rx = re.compile(pat, re.IGNORECASE)
        hit_line = None
        for idx, line in enumerate(lines, start=1):
            if rx.search(line):
                hit_line = idx
                break
        if hit_line is None and rx.search(text):
            hit_line = 1
        if hit_line is not None:
            findings.append({
                "rule_id": rid,
                "severity": sev,
                "title": title,
                "file": filename,
                "line": hit_line,
                "remediation": rem,
            })
    return findings


def score_findings(findings: List[Dict]) -> int:
    return max(0, 100 - sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in findings))


def audit_target(target: Path) -> Dict:
    files = [target] if target.is_file() else sorted(
        p for p in target.rglob("*") if p.is_file() and p.suffix in (".py", ".ts", ".js", ".json", ".sql", ".toml", ".yml", ".yaml")
    )
    findings: List[Dict] = []
    for f in files:
        findings.extend(scan_text(f.read_text(encoding="utf-8", errors="ignore"), f.name))
    sc = score_findings(findings)
    grade = "A" if sc >= 90 else "B" if sc >= 75 else "C" if sc >= 60 else "F"
    return {
        "tool": "SQLiteWALFTS5Tuning Mini",
        "version": VERSION,
        "rules_total": len(RULES),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "score": sc,
        "grade": grade,
        "findings": findings,
    }


def evaluate_pragma_bundle_mini(journal_mode: str, synchronous: str, busy_ms: int, foreign_keys: bool) -> bool:
    return journal_mode.upper() == "WAL" and synchronous.upper() in ("NORMAL", "FULL") and busy_ms >= 1000 and foreign_keys


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="SQLiteWALFTS5Tuning Mini")
    ap.add_argument("target", nargs="?", help="File or directory to validate")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="NONE")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "title": r[2], "remediation": r[3]} for r in RULES], indent=2))
        return 0
    if not args.target:
        ap.error("Provide a target path or --list-rules.")
    rep = audit_target(Path(args.target))
    print(json.dumps(rep, indent=2))
    if args.fail_on != "NONE":
        order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        th = order.index(args.fail_on)
        if any(order.index(f["severity"]) >= th for f in rep["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
