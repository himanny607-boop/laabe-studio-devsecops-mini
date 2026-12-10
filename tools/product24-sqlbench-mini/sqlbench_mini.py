#!/usr/bin/env python3
"""SQLBench Mini — Free Zero-Dependency SQLite EXPLAIN QUERY PLAN & PRAGMA Auditor.

Single-file Python 3.11+ CLI using strictly the Python standard library.
Detects SQLite full table scans (SCAN), temporary B-tree sorts, and PRAGMA
configuration warnings, and outputs Text, JSON, or Markdown reports.

MIT License — Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)
Website: https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

__version__ = "1.0.0"

_SCAN_RE = re.compile(
    r"\bSCAN\s+(?:TABLE\s+)?([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_USING_INDEX_RE = re.compile(r"\bUSING\s+(?:COVERING\s+)?INDEX\b", re.IGNORECASE)
_TEMP_BTREE_RE = re.compile(r"\bUSE\s+TEMP\s+B-TREE\s+FOR\s+(.+)$", re.IGNORECASE)

_SYNC_LABELS = {0: "OFF (0)", 1: "NORMAL (1)", 2: "FULL (2)", 3: "EXTRA (3)"}


@dataclass(frozen=True)
class PragmaResult:
    pragma: str
    current: str
    recommended: str
    status: str  # PASS | WARN | INFO
    message: str


@dataclass(frozen=True)
class QueryPlanResult:
    name: str
    sql: str
    plan_steps: list[str] = field(default_factory=list)
    full_scans: list[str] = field(default_factory=list)
    temp_btrees: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def status(self) -> str:
        if self.error:
            return "ERROR"
        if self.full_scans or self.temp_btrees:
            return "WARN"
        return "OK"


@dataclass
class MiniReport:
    database: str
    sqlite_version: str
    generated_at: str
    pragmas: list[PragmaResult]
    queries: list[QueryPlanResult]
    health_score: float
    grade: str
    gate_passed: bool
    gate_failures: list[str]

    @property
    def total_full_scans(self) -> int:
        return sum(len(q.full_scans) for q in self.queries)

    @property
    def total_temp_btrees(self) -> int:
        return sum(len(q.temp_btrees) for q in self.queries)

    @property
    def pragma_warnings(self) -> int:
        return sum(1 for p in self.pragmas if p.status == "WARN")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "SQLBench Mini",
            "version": __version__,
            "database": self.database,
            "sqlite_version": self.sqlite_version,
            "generated_at": self.generated_at,
            "summary": {
                "queries_audited": len(self.queries),
                "full_table_scans": self.total_full_scans,
                "temp_btrees": self.total_temp_btrees,
                "pragma_warnings": self.pragma_warnings,
                "health_score": round(self.health_score, 2),
                "grade": self.grade,
                "gate_passed": self.gate_passed,
                "gate_failures": list(self.gate_failures),
            },
            "pragmas": [asdict(p) for p in self.pragmas],
            "queries": [
                {
                    **asdict(q),
                    "status": q.status,
                }
                for q in self.queries
            ],
        }


def compute_grade(score: float) -> str:
    if score >= 90.0:
        return "A"
    if score >= 80.0:
        return "B"
    if score >= 70.0:
        return "C"
    if score >= 60.0:
        return "D"
    return "F"


def split_sql_statements(sql_text: str) -> list[tuple[str, str]]:
    """Split a `.sql` file into `(name, statement)` pairs."""
    results: list[tuple[str, str]] = []
    buf: list[str] = []
    name: str | None = None
    in_quote = False
    idx = 0

    for line in sql_text.splitlines():
        stripped = line.strip()
        if not buf and stripped.startswith("--"):
            m = re.match(r"^--\s*@name\s*:\s*(.+)$", stripped, re.IGNORECASE)
            if m:
                name = m.group(1).strip()
            continue
        if not buf and not stripped:
            continue

        buf.append(line)
        for i, ch in enumerate(line):
            if ch == "'":
                in_quote = not in_quote
            elif ch == "-" and not in_quote and i + 1 < len(line) and line[i + 1] == "-":
                break

        joined = "\n".join(buf).strip()
        if not in_quote and joined.endswith(";"):
            stmt = joined[:-1].strip()
            if stmt:
                idx += 1
                results.append((name or f"query_{idx}", stmt))
            buf = []
            name = None

    leftover = "\n".join(buf).strip().rstrip(";").strip()
    if leftover:
        idx += 1
        results.append((name or f"query_{idx}", leftover))
    return results


def check_pragmas(conn: sqlite3.Connection) -> list[PragmaResult]:
    """Inspect core SQLite PRAGMA settings."""
    cur = conn.cursor()
    out: list[PragmaResult] = []

    jm = str(cur.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    if jm == "wal":
        out.append(PragmaResult("journal_mode", "WAL", "WAL", "PASS", "Concurrent reads enabled."))
    elif jm == "memory":
        out.append(PragmaResult("journal_mode", "MEMORY", "WAL (disk DB)", "INFO", "In-memory database."))
    else:
        out.append(
            PragmaResult(
                "journal_mode",
                jm.upper(),
                "WAL",
                "WARN",
                "Consider PRAGMA journal_mode = WAL; for concurrent reads.",
            )
        )

    sync_val = int(cur.execute("PRAGMA synchronous").fetchone()[0])
    sync_str = _SYNC_LABELS.get(sync_val, str(sync_val))
    if sync_val == 0:
        out.append(
            PragmaResult(
                "synchronous",
                sync_str,
                "NORMAL (1) or FULL (2)",
                "WARN",
                "synchronous=OFF risks corruption on power loss.",
            )
        )
    else:
        out.append(PragmaResult("synchronous", sync_str, "NORMAL (1) or FULL (2)", "PASS", "Durable sync mode."))

    fk = int(cur.execute("PRAGMA foreign_keys").fetchone()[0])
    if fk == 1:
        out.append(PragmaResult("foreign_keys", "ON (1)", "ON (1)", "PASS", "Referential integrity enforced."))
    else:
        out.append(
            PragmaResult(
                "foreign_keys",
                "OFF (0)",
                "ON (1)",
                "WARN",
                "Enable PRAGMA foreign_keys = ON; on each connection.",
            )
        )

    cache_val = int(cur.execute("PRAGMA cache_size").fetchone()[0])
    page_size = int(cur.execute("PRAGMA page_size").fetchone()[0])
    cache_kib = abs(cache_val) if cache_val < 0 else (cache_val * page_size) // 1024
    cache_str = f"{cache_val} (~{cache_kib} KiB)"
    if cache_kib >= 16384:
        out.append(PragmaResult("cache_size", cache_str, ">= 16 MiB", "PASS", "Page cache sized for read workloads."))
    else:
        out.append(
            PragmaResult(
                "cache_size",
                cache_str,
                "-64000 (64 MiB)",
                "WARN",
                "Increase cache_size (e.g. PRAGMA cache_size = -64000;) to cut disk reads.",
            )
        )

    return out


def analyze_query(conn: sqlite3.Connection, name: str, sql: str) -> QueryPlanResult:
    """Run EXPLAIN QUERY PLAN on one SQL statement and flag full scans / temp B-trees."""
    clean_sql = sql.strip().rstrip(";")
    try:
        rows = conn.execute(f"EXPLAIN QUERY PLAN {clean_sql}").fetchall()
    except sqlite3.Error as exc:
        return QueryPlanResult(name=name, sql=clean_sql, error=str(exc))

    steps: list[str] = []
    scans: list[str] = []
    btrees: list[str] = []
    for row in rows:
        detail = str(row[3])
        steps.append(detail)
        m_scan = _SCAN_RE.search(detail)
        if m_scan and not _USING_INDEX_RE.search(detail):
            scans.append(m_scan.group(1))
        m_btree = _TEMP_BTREE_RE.search(detail)
        if m_btree:
            btrees.append(m_btree.group(1).strip())

    return QueryPlanResult(
        name=name,
        sql=clean_sql,
        plan_steps=steps,
        full_scans=scans,
        temp_btrees=btrees,
    )


def audit_sqlite(
    db_path: str | Path,
    queries: list[tuple[str, str]] | None = None,
    *,
    include_pragmas: bool = True,
    strict: bool = False,
    conn: sqlite3.Connection | None = None,
) -> MiniReport:
    """Audit a SQLite database for full table scans, temp B-trees, and PRAGMA health."""
    owns_conn = conn is None
    if conn is None:
        db_str = str(db_path)
        if db_str == ":memory:":
            conn = sqlite3.connect(":memory:")
        else:
            resolved = Path(db_str).expanduser().resolve()
            if not resolved.exists():
                raise FileNotFoundError(f"SQLite database not found: {resolved}")
            conn = sqlite3.connect(f"file:{resolved.as_posix()}?mode=ro", uri=True)

    try:
        sqlite_ver = str(conn.execute("SELECT sqlite_version()").fetchone()[0])
        pragmas = check_pragmas(conn) if include_pragmas else []
        q_results = [analyze_query(conn, name, sql) for name, sql in (queries or [])]

        score = 100.0
        for p in pragmas:
            if p.status == "WARN":
                score -= 8.0
        for q in q_results:
            if q.error:
                score -= 20.0
            score -= 15.0 * len(q.full_scans)
            score -= 6.0 * len(q.temp_btrees)
        score = max(0.0, min(100.0, round(score, 2)))

        failures: list[str] = []
        for q in q_results:
            if q.error:
                failures.append(f"Query '{q.name}' failed: {q.error}")
            if strict and q.full_scans:
                failures.append(f"Query '{q.name}' performs FULL TABLE SCAN on {', '.join(q.full_scans)}.")
            if strict and q.temp_btrees:
                failures.append(f"Query '{q.name}' triggers TEMP B-TREE for {', '.join(q.temp_btrees)}.")
        if strict:
            for p in pragmas:
                if p.status == "WARN":
                    failures.append(f"PRAGMA {p.pragma}={p.current} (recommended: {p.recommended}).")

        label = str(db_path) if str(db_path) == ":memory:" else Path(db_path).name
        return MiniReport(
            database=label,
            sqlite_version=sqlite_ver,
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            pragmas=pragmas,
            queries=q_results,
            health_score=score,
            grade=compute_grade(score),
            gate_passed=(len(failures) == 0),
            gate_failures=failures,
        )
    finally:
        if owns_conn:
            conn.close()


def render_text(report: MiniReport) -> str:
    lines = [
        "=" * 68,
        f"SQLBench Mini v{__version__} — SQLite Query Plan & PRAGMA Auditor",
        "=" * 68,
        f"Database     : {report.database} (SQLite {report.sqlite_version})",
        f"Health Score : {report.health_score:.1f} / 100 (Grade {report.grade}) | Gate: {'PASS' if report.gate_passed else 'FAIL'}",
        f"Findings     : Full Scans={report.total_full_scans} | Temp B-Trees={report.total_temp_btrees} | PRAGMA Warns={report.pragma_warnings}",
    ]
    if report.pragmas:
        lines.append("\n[PRAGMA Check]")
        for p in report.pragmas:
            lines.append(f"  [{p.status:4s}] {p.pragma:13s} = {p.current:22s} ({p.message})")
    if report.queries:
        lines.append("\n[Query Plans]")
        for q in report.queries:
            lines.append(f"  * {q.name} [{q.status}]")
            if q.error:
                lines.append(f"      Error: {q.error}")
            for step in q.plan_steps:
                lines.append(f"      Plan: {step}")
            if q.full_scans:
                lines.append(f"      WARN: FULL TABLE SCAN on {', '.join(q.full_scans)}")
            if q.temp_btrees:
                lines.append(f"      WARN: USE TEMP B-TREE FOR {', '.join(q.temp_btrees)}")
    if report.gate_failures:
        lines.append("\n[CI Gate Failures]")
        for f in report.gate_failures:
            lines.append(f"  - {f}")
    return "\n".join(lines) + "\n"


def render_json(report: MiniReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: MiniReport) -> str:
    lines = [
        "# SQLBench Mini — SQLite Audit Report",
        "",
        f"- **Database:** `{report.database}` (SQLite `{report.sqlite_version}`)",
        f"- **Health Score:** **{report.health_score:.1f} / 100** (Grade **{report.grade}**)",
        f"- **Gate:** **{'PASS' if report.gate_passed else 'FAIL'}**",
        f"- **Full Table Scans:** `{report.total_full_scans}` | **Temp B-Trees:** `{report.total_temp_btrees}` | **PRAGMA Warnings:** `{report.pragma_warnings}`",
    ]
    if report.pragmas:
        lines.append("\n## PRAGMA Check\n")
        lines.append("| PRAGMA | Status | Current | Recommended |")
        lines.append("| :--- | :---: | :--- | :--- |")
        for p in report.pragmas:
            lines.append(f"| `{p.pragma}` | **{p.status}** | `{p.current}` | `{p.recommended}` |")
    if report.queries:
        lines.append("\n## Query Plans\n")
        lines.append("| Query | Status | Full Scans | Temp B-Trees |")
        lines.append("| :--- | :---: | :--- | :--- |")
        for q in report.queries:
            scans = ", ".join(f"`{s}`" for s in q.full_scans) if q.full_scans else "None"
            btrees = ", ".join(q.temp_btrees) if q.temp_btrees else "None"
            lines.append(f"| `{q.name}` | **{q.status}** | {scans} | {btrees} |")
    if report.gate_failures:
        lines.append("\n## Gate Failures\n")
        for f in report.gate_failures:
            lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sqlbench_mini",
        description="SQLBench Mini — Free Zero-Dependency SQLite Query Plan & PRAGMA Auditor",
    )
    parser.add_argument("database", help="Path to SQLite .db file.")
    parser.add_argument("--query", action="append", default=[], help="SQL SELECT query to audit (repeatable).")
    parser.add_argument("--sql-file", type=str, default=None, help="Path to a .sql file with queries.")
    parser.add_argument("--no-pragmas", action="store_true", help="Skip PRAGMA health checks.")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on any full scan, temp B-tree, or PRAGMA WARN.")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--out", type=str, default=None, help="Optional output file path.")
    parser.add_argument("--version", action="version", version=f"SQLBench Mini {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    queries: list[tuple[str, str]] = []
    for idx, q in enumerate(args.query, start=1):
        if q.strip():
            queries.append((f"query_{idx}", q.strip()))
    if args.sql_file:
        text = Path(args.sql_file).read_text(encoding="utf-8")
        queries.extend(split_sql_statements(text))

    try:
        report = audit_sqlite(
            args.database,
            queries,
            include_pragmas=not args.no_pragmas,
            strict=args.strict,
        )
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    else:
        rendered = render_text(report)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return 0 if report.gate_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
