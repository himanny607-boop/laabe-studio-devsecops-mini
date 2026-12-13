#!/usr/bin/env python3
"""DBSlowSQLIndex Mini — MIT 8-Rule Offline SlowSQL & EXPLAIN Plan Validator.

Open-source companion to Product71 ($9 100-Fix Playbook at https://whop.com/laabe-studio/).
Zero third-party dependencies. Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    pattern: str
    remediation: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("SQLM001", "HIGH", "SELECT * fetches unnecessary columns and breaks Index-Only Scans", r"\bSELECT\s+\*\s+FROM\b", "Select explicit columns only."),
    MiniRule("SQLM002", "CRITICAL", "Leading wildcard LIKE '%term%' bypasses standard B-Tree indexes", r"\bI?LIKE\s+'%[^']*'", "Use pg_trgm GIN index or full-text tsvector index."),
    MiniRule("SQLM003", "CRITICAL", "Deep OFFSET pagination scans and discards thousands of rows", r"\bOFFSET\s+(?:[5-9]\d{2}|[1-9]\d{3,})\b", "Switch to keyset (cursor) pagination."),
    MiniRule("SQLM004", "CRITICAL", "ORDER BY RANDOM() triggers full-table O(N log N) sort", r"\bORDER\s+BY\s+RANDOM\s*\(\s*\)", "Use TABLESAMPLE or indexed random ID range lookup."),
    MiniRule("SQLM005", "CRITICAL", "Function wrapped on indexed column in WHERE disables B-Tree", r"\bWHERE\b[^\n;]*\b(?:LOWER|UPPER|DATE_TRUNC)\s*\(\s*[a-z_][a-z0-9_\.]*\s*\)\s*=", "Add matching expression index (e.g., ON users (LOWER(email)))."),
    MiniRule("SQLM006", "CRITICAL", "CREATE INDEX missing CONCURRENTLY blocks production writes", r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)", "Always run CREATE INDEX CONCURRENTLY in production."),
    MiniRule("SQLM007", "CRITICAL", "NOT IN (SELECT ...) suffers NULL traps and slow anti-joins", r"\bNOT\s+IN\s*\(\s*SELECT\b", "Rewrite using NOT EXISTS for NULL safety and Hash Anti Join."),
    MiniRule("SQLM008", "HIGH", "Job queue SELECT ... FOR UPDATE missing SKIP LOCKED", r"\bFOR\s+UPDATE\b(?![^\n;]*SKIP\s+LOCKED)", "Add SKIP LOCKED to avoid worker lock convoy stalls."),
)

SEV_WEIGHT = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6}


def scan_sql(content: str, file_label: str = "<stdin>") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        s = line.strip()
        if s.startswith("--") or s.startswith("#"):
            continue
        for r in RULES:
            if re.search(r.pattern, line, re.IGNORECASE):
                findings.append({
                    "rule_id": r.rule_id,
                    "severity": r.severity,
                    "title": r.title,
                    "file": file_label,
                    "line": idx,
                    "remediation": r.remediation,
                })
    return findings


def diagnose_explain(plan_text: str) -> dict[str, Any]:
    issues: list[str] = []
    if re.search(r"Seq Scan on\s+\S+", plan_text, re.IGNORECASE):
        issues.append("SEQ_SCAN_DETECTED")
    m_rm = re.search(r"Rows Removed by Filter:\s*(\d+)", plan_text, re.IGNORECASE)
    if m_rm and int(m_rm.group(1)) >= 1000:
        issues.append("HIGH_FILTER_DISCARD")
    if re.search(r"Sort Method:\s*external\s+(?:merge\s+)?Disk", plan_text, re.IGNORECASE):
        issues.append("DISK_SORT_SPILL")
    m_hf = re.search(r"Heap Fetches:\s*(\d+)", plan_text, re.IGNORECASE)
    if m_hf and int(m_hf.group(1)) >= 500:
        issues.append("STALE_VISIBILITY_MAP")
    return {
        "issues_count": len(issues),
        "issues": issues,
        "health_score": max(0, 100 - len(issues) * 25),
    }


def compute_score(findings: list[dict[str, Any]]) -> int:
    return max(0, 100 - sum(SEV_WEIGHT.get(f["severity"], 5) for f in findings))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="db_slowsql_index_mini")
    p.add_argument("target", nargs="?")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--explain-file", help="Analyze EXPLAIN (ANALYZE, BUFFERS) output file")
    p.add_argument("--fail-on-findings", action="store_true")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2))
        return 0
    if args.explain_file:
        ep = Path(args.explain_file)
        if not ep.exists():
            print(f"Error: file not found: {ep}", file=sys.stderr)
            return 2
        print(json.dumps(diagnose_explain(ep.read_text(encoding="utf-8", errors="replace")), indent=2))
        return 0
    if not args.target:
        p.print_help()
        return 0

    target = Path(args.target)
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2
    files = [target] if target.is_file() else sorted(f for f in target.rglob("*") if f.is_file() and f.suffix.lower() in {".sql", ".py", ".ts", ".js"})
    all_findings: list[dict[str, Any]] = []
    for f in files:
        all_findings.extend(scan_sql(f.read_text(encoding="utf-8", errors="replace"), f.name))
    print(json.dumps({"files_scanned": len(files), "score": compute_score(all_findings), "findings": all_findings}, indent=2))
    return 1 if (args.fail_on_findings and all_findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
