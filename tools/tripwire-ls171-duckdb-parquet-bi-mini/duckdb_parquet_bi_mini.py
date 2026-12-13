#!/usr/bin/env python3
"""DuckDBParquetBI Mini — MIT Open-Source Companion for LS-171 ($24).

8 core DuckDB + Parquet cost/safety rules (DKPM001-DKPM008) + Zero-Warehouse ROI estimator.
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
    fix: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("DKPM001", "HIGH", "Uncompressed or GZIP Parquet export instead of ZSTD",
             r"COMPRESSION\s+['\"]?(?:UNCOMPRESSED|NONE|GZIP)['\"]?",
             "Use COMPRESSION 'ZSTD' for optimal storage ratio and fast vectorized decode."),
    MiniRule("DKPM002", "HIGH", "High-cardinality key in Parquet PARTITION_BY",
             r"PARTITION_BY\s*\([^)]*(?:user_id|uuid|event_id|session_id)",
             "Partition by low-cardinality temporal keys like (year, month) or (dt)."),
    MiniRule("DKPM003", "HIGH", "SELECT * on Parquet defeats column projection pruning",
             r"SELECT\s+\*\s+FROM\s+(?:read_parquet|parquet_scan)",
             "Select only explicit columns required by BI queries."),
    MiniRule("DKPM004", "HIGH", "Function wrapped around partition key breaks partition pruning",
             r"WHERE\s+[^\n]*(?:DATE_TRUNC|STRFTIME|YEAR|MONTH)\s*\([^)\n]*\b(?:dt|event_date)\b",
             "Use direct range predicates: dt >= '2027-01-01' AND dt < '2027-02-01'."),
    MiniRule("DKPM005", "CRITICAL", "Unlimited DuckDB memory_limit risks host OOM",
             r"memory_limit\s*[:=]\s*['\"]?(?:0|unlimited|none)['\"]?",
             "Set explicit memory_limit (e.g. '4GB') and configure temp_directory."),
    MiniRule("DKPM006", "CRITICAL", "Hardcoded S3 access key in SQL script",
             r"SET\s+s3_(?:access_key_id|secret_access_key)\s*=\s*['\"][^'\"]{6,}['\"]",
             "Use CREATE SECRET ... (TYPE S3, PROVIDER CREDENTIAL_CHAIN)."),
    MiniRule("DKPM007", "HIGH", "Unbounded recursive S3 wildcard s3://.../**/*.parquet",
             r"s3://[^'\"\s]+/\*\*/\*\.parquet",
             "Scope remote S3 Parquet globs to explicit date partitions."),
    MiniRule("DKPM008", "CRITICAL", "S3 TLS disabled via s3_use_ssl = false",
             r"s3_use_ssl\s*[:=]\s*(?:false|0|False)",
             "Always enforce SET s3_use_ssl = true."),
)


def scan_text(text: str, filename: str = "query.sql") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for r in RULES:
        rx = re.compile(r.pattern, re.IGNORECASE)
        for line_no, line in enumerate(text.splitlines(), start=1):
            if rx.search(line):
                findings.append({
                    "rule_id": r.rule_id, "severity": r.severity, "title": r.title,
                    "file": filename, "line": line_no, "fix": r.fix,
                })
    return findings


def estimate_zero_warehouse_savings(raw_gb_month: float, queries_per_day: int, avg_scan_gb: float = 2.0, vps_usd: float = 24.0) -> dict[str, float]:
    zstd_gb = round(raw_gb_month / 4.2, 2)
    scanned_tb = (queries_per_day * 30.0 * avg_scan_gb) / 1024.0
    bq_usd = round(scanned_tb * 6.25 + raw_gb_month * 0.02, 2)
    duck_usd = round(vps_usd + zstd_gb * 0.015, 2)
    return {
        "zstd_compressed_gb": zstd_gb,
        "bigquery_monthly_usd": bq_usd,
        "duckdb_monthly_usd": duck_usd,
        "monthly_savings_usd": round(max(0.0, bq_usd - duck_usd), 2),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="DuckDBParquetBI Mini (LS-171 MIT Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--scan", type=Path, default=None)
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)
    if args.list_rules:
        if args.as_json:
            print(json.dumps([asdict(r) for r in RULES], indent=2))
        else:
            for r in RULES:
                print(f"{r.rule_id} [{r.severity}] {r.title}")
        return 0
    if args.scan:
        if not args.scan.exists():
            return 2
        findings = scan_text(args.scan.read_text(encoding="utf-8", errors="ignore"), args.scan.name)
        print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
        return 1 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
