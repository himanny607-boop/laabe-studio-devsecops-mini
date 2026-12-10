#!/usr/bin/env python3
"""CSVGuard Mini — Free Zero-Dependency CSV Header, Missing-Value & Primary-Key Auditor.

Single-file Python 3.11+ CLI by Laabe Studio (QuanTong Master Inc).
Upgrade to CSVGuard Pro (LS-33, $89) for full declarative JSON Schema types,
TSV/JSONL streaming, automated clean/quarantine CSV export, and SARIF 2.1.0 CI gates:
https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__version__ = "1.0.0"
__product__ = "CSVGuard Mini"


@dataclass(frozen=True)
class DuplicateHit:
    """Record of a duplicate primary key occurrence."""

    row_number: int
    first_seen_row: int
    key_value: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "row_number": self.row_number,
            "first_seen_row": self.first_seen_row,
            "key_value": self.key_value,
        }


@dataclass
class MiniAuditReport:
    """Result summary produced by CSVGuard Mini."""

    input_file: str
    headers: list[str] = field(default_factory=list)
    required_columns: list[str] = field(default_factory=list)
    missing_columns: list[str] = field(default_factory=list)
    primary_key: list[str] = field(default_factory=list)
    total_rows: int = 0
    malformed_rows: int = 0
    missing_value_counts: dict[str, int] = field(default_factory=dict)
    missing_value_rates_pct: dict[str, float] = field(default_factory=dict)
    total_missing_cells: int = 0
    duplicate_count: int = 0
    duplicates: list[DuplicateHit] = field(default_factory=list)
    quality_score: float = 100.0
    quality_grade: str = "A"

    @property
    def passed(self) -> bool:
        return (
            not self.missing_columns
            and self.malformed_rows == 0
            and self.duplicate_count == 0
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "product": __product__,
            "version": __version__,
            "input_file": self.input_file,
            "passed": self.passed,
            "quality_score": round(self.quality_score, 2),
            "quality_grade": self.quality_grade,
            "headers": self.headers,
            "required_columns": self.required_columns,
            "missing_columns": self.missing_columns,
            "primary_key": self.primary_key,
            "total_rows": self.total_rows,
            "malformed_rows": self.malformed_rows,
            "total_missing_cells": self.total_missing_cells,
            "missing_value_counts": self.missing_value_counts,
            "missing_value_rates_pct": self.missing_value_rates_pct,
            "duplicate_count": self.duplicate_count,
            "duplicates": [d.to_dict() for d in self.duplicates],
        }


def _grade(score: float) -> str:
    if score >= 95.0:
        return "A"
    if score >= 85.0:
        return "B"
    if score >= 70.0:
        return "C"
    if score >= 50.0:
        return "D"
    return "F"


def audit_csv(
    csv_path: str | Path,
    required_columns: list[str] | None = None,
    primary_key: list[str] | None = None,
    delimiter: str = ",",
    max_duplicates: int = 200,
) -> MiniAuditReport:
    """Audit a CSV file for header contract, missing values, and duplicate keys."""
    target = Path(csv_path)
    if not target.is_file():
        raise FileNotFoundError(f"CSV file not found: {target.name}")

    req_cols = [c.strip() for c in (required_columns or []) if c.strip()]
    pk_cols = [c.strip() for c in (primary_key or []) if c.strip()]

    report = MiniAuditReport(
        input_file=target.name,
        required_columns=req_cols,
        primary_key=pk_cols,
    )

    with target.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle, delimiter=delimiter)
        try:
            raw_headers = next(reader)
        except StopIteration:
            report.missing_columns = list(req_cols)
            if report.missing_columns:
                report.quality_score = max(0.0, 100.0 - 25.0 * len(report.missing_columns))
                report.quality_grade = _grade(report.quality_score)
            return report

        headers = [h.strip() for h in raw_headers]
        report.headers = headers
        header_set = set(headers)

        missing_req = [c for c in req_cols if c not in header_set]
        missing_pk = [c for c in pk_cols if c not in header_set and c not in missing_req]
        report.missing_columns = missing_req + missing_pk

        missing_counter: Counter[str] = Counter({h: 0 for h in headers})
        seen_keys: dict[tuple[str, ...], int] = {}
        can_check_pk = bool(pk_cols) and all(c in header_set for c in pk_cols)
        header_len = len(headers)

        for row_num, values in enumerate(reader, start=2):
            if not any(cell.strip() for cell in values):
                continue
            report.total_rows += 1
            if len(values) != header_len:
                report.malformed_rows += 1
                continue

            row_map = {headers[i]: values[i].strip() for i in range(header_len)}
            for col in headers:
                if row_map[col] == "":
                    missing_counter[col] += 1
                    report.total_missing_cells += 1

            if can_check_pk:
                key_tuple = tuple(row_map[k] for k in pk_cols)
                if all(part != "" for part in key_tuple):
                    if key_tuple in seen_keys:
                        report.duplicate_count += 1
                        if len(report.duplicates) < max_duplicates:
                            report.duplicates.append(
                                DuplicateHit(
                                    row_number=row_num,
                                    first_seen_row=seen_keys[key_tuple],
                                    key_value="|".join(key_tuple),
                                )
                            )
                    else:
                        seen_keys[key_tuple] = row_num

    report.missing_value_counts = {h: missing_counter[h] for h in headers}
    if report.total_rows > 0:
        report.missing_value_rates_pct = {
            h: round((missing_counter[h] / report.total_rows) * 100.0, 2)
            for h in headers
        }
    else:
        report.missing_value_rates_pct = {h: 0.0 for h in headers}

    # Score calculation
    header_penalty = min(40.0, len(report.missing_columns) * 15.0)
    if report.total_rows > 0 and headers:
        malformed_penalty = (report.malformed_rows / report.total_rows) * 35.0
        dup_penalty = (report.duplicate_count / report.total_rows) * 30.0
        total_cells = report.total_rows * len(headers)
        null_penalty = (report.total_missing_cells / total_cells) * 20.0
    else:
        malformed_penalty = 0.0
        dup_penalty = 0.0
        null_penalty = 0.0

    score = max(
        0.0,
        min(100.0, 100.0 - header_penalty - malformed_penalty - dup_penalty - null_penalty),
    )
    report.quality_score = round(score, 2)
    report.quality_grade = _grade(report.quality_score)
    return report


def render_text(report: MiniAuditReport) -> str:
    """Render concise human-readable CLI audit report."""
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"=== {__product__} v{__version__} — CSV Health Report ===",
        f"Status        : {status}",
        f"File          : {report.input_file}",
        f"Quality Score : {report.quality_score:.2f}/100 (Grade {report.quality_grade})",
        f"Rows Audited  : {report.total_rows} (Malformed: {report.malformed_rows}, Duplicates: {report.duplicate_count})",
        f"Columns ({len(report.headers)}) : {', '.join(report.headers) if report.headers else '(none)'}",
    ]
    if report.missing_columns:
        lines.append(f"Missing Cols  : {', '.join(report.missing_columns)}")
    if report.headers:
        lines.append("")
        lines.append("Missing Value Summary:")
        for col in report.headers:
            cnt = report.missing_value_counts.get(col, 0)
            pct = report.missing_value_rates_pct.get(col, 0.0)
            lines.append(f"  - {col:<20} missing={cnt} ({pct:.2f}%)")
    if report.duplicates:
        lines.append("")
        lines.append(f"Duplicate Primary Keys ({'+'.join(report.primary_key)}):")
        for hit in report.duplicates[:20]:
            lines.append(
                f"  - row {hit.row_number}: '{hit.key_value}' (first seen row {hit.first_seen_row})"
            )
    return "\n".join(lines)


def render_json(report: MiniAuditReport) -> str:
    """Render structured JSON audit report."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_markdown(report: MiniAuditReport) -> str:
    """Render Markdown audit report suitable for PRs and data runbooks."""
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"# {__product__} Audit Report ({status})",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| File | `{report.input_file}` |",
        f"| Quality Score | **{report.quality_score:.2f} / 100** (Grade **{report.quality_grade}**) |",
        f"| Rows Audited | {report.total_rows} |",
        f"| Malformed Rows | {report.malformed_rows} |",
        f"| Duplicate Keys | {report.duplicate_count} |",
        f"| Missing Columns | {', '.join(f'`{c}`' for c in report.missing_columns) or 'None'} |",
        "",
    ]
    if report.headers:
        lines.extend(
            [
                "## Missing Values by Column",
                "",
                "| Column | Missing Count | Missing Rate |",
                "| --- | ---: | ---: |",
            ]
        )
        for col in report.headers:
            cnt = report.missing_value_counts.get(col, 0)
            pct = report.missing_value_rates_pct.get(col, 0.0)
            lines.append(f"| `{col}` | {cnt} | {pct:.2f}% |")
        lines.append("")

    if report.duplicates:
        lines.extend(
            [
                f"## Duplicate Keys (`{'+'.join(report.primary_key)}`)",
                "",
                "| Row | First Seen Row | Key Value |",
                "| ---: | ---: | --- |",
            ]
        )
        for hit in report.duplicates[:20]:
            lines.append(f"| {hit.row_number} | {hit.first_seen_row} | `{hit.key_value}` |")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="csvguard_mini.py",
        description=(
            "CSVGuard Mini — Free zero-dependency CSV header contract, "
            "missing-value profiler, and duplicate primary-key detector."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{__product__} {__version__}")
    parser.add_argument("csv_file", help="Path to CSV file to audit.")
    parser.add_argument(
        "--require-columns",
        default="",
        help="Comma-separated list of required header column names.",
    )
    parser.add_argument(
        "--primary-key",
        default="",
        help="Primary key column name (or comma-separated composite key).",
    )
    parser.add_argument(
        "--delimiter",
        default=",",
        help="Field delimiter (default: ',').",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if missing columns, malformed rows, or duplicates exist.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    req_cols = [c.strip() for c in args.require_columns.split(",") if c.strip()]
    pk_cols = [c.strip() for c in args.primary_key.split(",") if c.strip()]

    try:
        report = audit_csv(
            args.csv_file,
            required_columns=req_cols,
            primary_key=pk_cols,
            delimiter=args.delimiter,
        )
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(render_json(report))
    elif args.format == "markdown":
        print(render_markdown(report))
    else:
        print(render_text(report))

    if args.strict and not report.passed:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
