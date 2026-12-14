#!/usr/bin/env python3
"""SQLWindowCTERef Mini — 8-Rule Postgres/SQLite/DuckDB Window Function & CTE Validator."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

VERSION = "2.20.0"
SKU = "PRODUCT79-MINI"
TOOL_NAME = "sql-window-cte-mini"

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# (rule_id, severity, title, pattern, remediation)
RULES: list[tuple[str, str, str, str, str]] = [
  [
    "SQLM001",
    "HIGH",
    "SELECT * inside CTE/query blocks projection pushdown",
    "\\bSELECT\\s+\\*\\s+FROM\\b",
    "Select explicit columns instead of SELECT *."
  ],
  [
    "SQLM002",
    "HIGH",
    "Deep OFFSET pagination causes full scan",
    "\\bOFFSET\\s+\\d{3,}\\b",
    "Switch to keyset pagination WHERE (ts, id) < ($1, $2)."
  ],
  [
    "SQLM003",
    "CRITICAL",
    "NOT IN (SELECT ...) nullable anti-join trap",
    "\\bNOT\\s+IN\\s*\\(\\s*SELECT\\b",
    "Use NOT EXISTS or LEFT JOIN ... IS NULL."
  ],
  [
    "SQLM004",
    "HIGH",
    "WITH RECURSIVE missing depth guard",
    "\\bWITH\\s+RECURSIVE\\b(?![^;]*(depth|lvl|level|limit|<))",
    "Add explicit depth limit (WHERE depth < 20)."
  ],
  [
    "SQLM005",
    "HIGH",
    "LAST_VALUE missing UNBOUNDED FOLLOWING frame",
    "\\bLAST_VALUE\\s*\\([^)]+\\)\\s+OVER\\s*\\((?![^)]*UNBOUNDED\\s+FOLLOWING)",
    "Add ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING."
  ],
  [
    "SQLM006",
    "HIGH",
    "Leading wildcard LIKE disables B-tree index",
    "\\bLIKE\\s+'%[^']+'",
    "Use prefix LIKE, pg_trgm GIN, or SQLite FTS5."
  ],
  [
    "SQLM007",
    "MEDIUM",
    "UNION instead of UNION ALL triggers redundant sort",
    "\\bUNION\\s+SELECT\\b",
    "Prefer UNION ALL for disjoint sets."
  ],
  [
    "SQLM008",
    "HIGH",
    "Blocking CREATE INDEX without CONCURRENTLY",
    "\\bCREATE\\s+INDEX\\s+(?!CONCURRENTLY|IF\\s+NOT\\s+EXISTS)",
    "Use CREATE INDEX CONCURRENTLY in Postgres production."
  ]
]

COMPILED = [(rid, sev, title, re.compile(pat, re.IGNORECASE), rem) for rid, sev, title, pat, rem in RULES]


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    remediation: str


def scan_text(text: str, filename: str = "<stdin>") -> list[Finding]:
    hits: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for lineno, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("//") or s.startswith("--"):
            continue
        for rid, sev, title, rx, rem in COMPILED:
            if rx.search(raw):
                key = (rid, lineno)
                if key not in seen:
                    seen.add(key)
                    hits.append(Finding(rid, sev, title, filename, lineno, s[:120], rem))
    return hits


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    score = max(0, 100 - sum(SEVERITY_WEIGHT.get(f.severity, 5) for f in findings))
    grade = "A" if score >= 95 else "B" if score >= 85 else "C" if score >= 70 else "D" if score >= 50 else "F"
    return score, grade


def check_window_sum(n_items: int) -> dict[str, Any]:
    import sqlite3
    con = sqlite3.connect(":memory:")
    try:
        cur = con.cursor()
        tot = cur.execute(
            "WITH RECURSIVE s(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM s WHERE n < ?) "
            "SELECT MAX(rt) FROM (SELECT SUM(n) OVER (ORDER BY n ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS rt FROM s)",
            (max(1, n_items),),
        ).fetchone()[0]
        expected = max(1, n_items) * (max(1, n_items) + 1) // 2
        return {"n": max(1, n_items), "window_running_total": tot, "expected": expected, "ok": tot == expected}
    finally:
        con.close()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog=TOOL_NAME, description="SQLWindowCTERef Mini — 8-Rule Postgres/SQLite/DuckDB Window Function & CTE Validator.")
    p.add_argument("target", nargs="?", help="File to validate")
    p.add_argument("--list-rules", action="store_true", help="List all 8 MIT mini rules")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="NONE")
    p.add_argument("--check-window", type=int, metavar="N", help="Run live offline SQLite recursive CTE + window sum for 1..N")
    args = p.parse_args(argv)

    if args.list_rules:
        for rid, sev, title, _, rem in RULES:
            print(f"{rid} [{sev}] {title} -> {rem}")
        return 0

    if args.check_window is not None:
        rep = check_window_sum(args.check_window)
        print(json.dumps(rep, indent=2))
        return 0 if rep["ok"] else 2

    if not args.target:
        p.print_help()
        return 1

    fp = Path(args.target)
    if not fp.exists():
        print(f"ERROR: Not found: {args.target}", file=sys.stderr)
        return 1

    hits = scan_text(fp.read_text(encoding="utf-8", errors="replace"), fp.name)
    score, grade = compute_score(hits)

    if args.format == "json":
        print(json.dumps({"tool": TOOL_NAME, "sku": SKU, "version": VERSION, "score": score, "grade": grade, "findings": [asdict(h) for h in hits]}, indent=2))
    else:
        print(f"{TOOL_NAME} v{VERSION} | Score: {score}/100 (Grade {grade}) | Findings: {len(hits)}")
        for h in hits:
            print(f"  [{h.severity}] {h.rule_id} L{h.line}: {h.title} -> {h.remediation}")

    if args.fail_on != "NONE":
        thr = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(h.severity, 0) >= thr for h in hits):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
