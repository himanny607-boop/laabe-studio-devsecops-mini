#!/usr/bin/env python3
"""Platinum80thSchemaMigrationGate Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERSION = "1.0.0"
SEVERITY_PENALTY = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}
SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# (rule_id, severity, title, remediation, regex)
RULES: List[Tuple[str, str, str, str, str]] = [
    ('MIGM001', 'CRITICAL', 'CREATE INDEX without CONCURRENTLY blocks production writes', 'Use CREATE INDEX CONCURRENTLY outside transaction blocks.', r'\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)'),
    ('MIGM002', 'CRITICAL', 'ADD COLUMN NOT NULL without DEFAULT rewrites live table', 'Add nullable column, backfill in batches, then validate constraint.', r'\bADD\s+COLUMN\s+\w+\s+[\w\(\)]+\s+NOT\s+NULL(?!\s+DEFAULT\b)'),
    ('MIGM003', 'CRITICAL', 'ALTER COLUMN TYPE acquires ACCESS EXCLUSIVE full table rewrite', 'Use Expand-Contract shadow column + dual-write + batched backfill.', r'\bALTER\s+COLUMN\s+\w+\s+(?:SET\s+DATA\s+)?TYPE\b'),
    ('MIGM004', 'CRITICAL', 'DROP COLUMN / DROP TABLE breaks rolling N-1 pods', 'Decouple schema contract to release N+1 after zero reads/writes.', r'\b(?:DROP\s+TABLE\s+(?!IF\s+EXISTS\s+_tmp_)|ALTER\s+TABLE\s+\w+\s+DROP\s+COLUMN)\b'),
    ('MIGM005', 'CRITICAL', 'lock_timeout=0 risks queueing behind long queries and stalling traffic', 'Set lock_timeout <= 5s with automated retry backoff.', r'\block_timeout\s*(?:=|:)\s*[\'"]?0(?:ms|s)?[\'"]?'),
    ('MIGM006', 'CRITICAL', 'Automatic rollback gate disabled (auto_rollback_enabled: false)', 'Enable auto_rollback_enabled: true with verified down_sql.', r'"?auto_rollback_enabled"?\s*[:=]\s*(?:false|False)'),
    ('MIGM007', 'HIGH', 'Missing rollback_sql / down migration script', 'Pair every up migration with a tested rollback_sql.', r'"?rollback_sql"?\s*[:=]\s*(?:null|None|"")'),
    ('MIGM008', 'HIGH', 'Unbounded UPDATE without WHERE clause locks entire table', 'Chunk backfills by primary key range (1k-5k rows/batch).', r'\bUPDATE\s+\w+\s+SET\s+(?![^\n;]*\bWHERE\b)[^\n;]+;'),
]


def scan_text(text: str, filename: str = "<input>") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    lines = text.splitlines()
    for rid, sev, title, rem, pat in RULES:
        rx = re.compile(pat, re.IGNORECASE)
        hit_line: Optional[int] = None
        for idx, line in enumerate(lines, start=1):
            st = line.strip()
            if st.startswith("#") or st.startswith("--"):
                continue
            if rx.search(line):
                hit_line = idx
                break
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


def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    penalty = sum(SEVERITY_PENALTY.get(f["severity"], 2) for f in findings)
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return score, grade


def scan_path(target: Path) -> Dict[str, Any]:
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    all_findings: List[Dict[str, Any]] = []
    for f in files:
        rel = f.name if target.is_file() else str(f.relative_to(target))
        all_findings.extend(scan_text(f.read_text(encoding="utf-8", errors="replace"), rel))
    score, grade = compute_score(all_findings)
    return {
        "tool": "Platinum80thSchemaMigrationGate Mini",
        "version": VERSION,
        "rules_evaluated": len(RULES),
        "files_scanned": len(files),
        "score": score,
        "grade": grade,
        "total_findings": len(all_findings),
        "findings": all_findings,
    }


def dry_run_sqlite_migration(up_sql: str, down_sql: str) -> Dict[str, Any]:
    import sqlite3
    if not down_sql.strip():
        return {"status": "FAIL", "reason": "EMPTY_ROLLBACK"}
    conn = sqlite3.connect(":memory:")
    try:
        conn.executescript(up_sql)
        conn.executescript(down_sql)
        return {"status": "PASS", "edition_tier": "platinum_80th"}
    except Exception as exc:
        return {"status": "FAIL", "reason": str(exc)}
    finally:
        conn.close()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Platinum80thSchemaMigrationGate Mini (MIT Zero-Dep CLI)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--scan", type=str)
    parser.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="NONE")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps([
            {"rule_id": r[0], "severity": r[1], "title": r[2], "remediation": r[3]}
            for r in RULES
        ], indent=2))
        return 0
    if args.scan:
        rep = scan_path(Path(args.scan))
        print(json.dumps(rep, indent=2))
        if args.fail_on != "NONE":
            thresh = SEVERITY_ORDER[args.fail_on]
            if any(SEVERITY_ORDER.get(f["severity"], 0) >= thresh for f in rep["findings"]):
                return 2
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
