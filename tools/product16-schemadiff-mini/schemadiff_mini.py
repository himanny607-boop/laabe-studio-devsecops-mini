#!/usr/bin/env python3
"""
SchemaDiff Mini (Product 16 — $0+ PWYW Free Edition)
Zero-Dependency Offline SQLite Table Summary & CSV Header Contract Diff CLI.

Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)
Free Online Tools: https://laabe-studio.pages.dev/tools/
Pro Upgrade (LS-18 SchemaDiff Pro $99 & LS-20 18-Toolkit Enterprise Vault $199): https://laabe-studio.pages.dev/

Pure Python 3.9+ standard library only. Zero pip install, 100% offline.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sqlite3
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

VERSION = "1.0.0"
PRODUCT_SKU = "Product16"
STOREFRONT_URL = "https://laabe-studio.pages.dev/"
FREE_TOOLS_URL = "https://laabe-studio.pages.dev/tools/"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def inspect_sqlite_schema(source: Path) -> Dict[str, Any]:
    """Summarize tables, columns, primary keys, NOT NULL flags, indexes, and SHA-256 fingerprint."""
    if not source.exists():
        raise FileNotFoundError(f"SQLite source not found: {source}")

    is_sql = source.suffix.lower() == ".sql"
    conn = sqlite3.connect(":memory:") if is_sql else sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    try:
        if is_sql:
            conn.executescript(source.read_text(encoding="utf-8"))

        table_rows = conn.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
            ORDER BY name ASC
            """
        ).fetchall()

        tables: List[Dict[str, Any]] = []
        canonical_parts: List[str] = []

        for (tname,) in table_rows:
            safe_t = tname.replace('"', '""')
            col_rows = conn.execute(f'PRAGMA table_info("{safe_t}")').fetchall()
            idx_rows = conn.execute(f'PRAGMA index_list("{safe_t}")').fetchall()
            columns = []
            for cid, cname, ctype, notnull, dflt, pk in col_rows:
                norm_type = (ctype or "ANY").strip().upper()
                columns.append(
                    {
                        "name": cname,
                        "type": norm_type,
                        "not_null": bool(notnull),
                        "default": dflt,
                        "primary_key": bool(pk),
                    }
                )
                canonical_parts.append(f"{tname}.{cname}:{norm_type}:nn={int(bool(notnull))}:pk={int(bool(pk))}")

            tables.append(
                {
                    "table": tname,
                    "column_count": len(columns),
                    "index_count": len(idx_rows),
                    "primary_keys": [c["name"] for c in columns if c["primary_key"]],
                    "columns": columns,
                }
            )

        fingerprint = hashlib.sha256("\n".join(canonical_parts).encode("utf-8")).hexdigest()[:16]
        return {
            "mode": "sqlite-summary",
            "tool": f"SchemaDiff Mini v{VERSION}",
            "sku": PRODUCT_SKU,
            "generated_at": _utc_now_iso(),
            "source_name": source.name,
            "source_kind": "sql_ddl" if is_sql else "sqlite_db",
            "table_count": len(tables),
            "total_columns": sum(t["column_count"] for t in tables),
            "total_indexes": sum(t["index_count"] for t in tables),
            "schema_fingerprint": fingerprint,
            "tables": tables,
        }
    finally:
        conn.close()


def _read_csv_header_info(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"CSV file not found: {path}")
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh)
        rows = list(reader)
    if not rows:
        return {"name": path.name, "headers": [], "duplicates": [], "row_count": 0, "mismatched_rows": 0}
    headers = [h.strip() for h in rows[0]]
    counts = Counter(headers)
    duplicates = sorted(h for h, c in counts.items() if c > 1)
    expected = len(headers)
    data_rows = [r for r in rows[1:] if any(cell.strip() for cell in r)]
    mismatched = sum(1 for r in data_rows if len(r) != expected)
    return {
        "name": path.name,
        "headers": headers,
        "duplicates": duplicates,
        "row_count": len(data_rows),
        "mismatched_rows": mismatched,
    }


def diff_csv_headers(base_csv: Path, target_csv: Path) -> Dict[str, Any]:
    """Compare two CSV files' header contracts (added, removed, reordered, duplicates, row width mismatches)."""
    left = _read_csv_header_info(base_csv)
    right = _read_csv_header_info(target_csv)

    left_set = set(left["headers"])
    right_set = set(right["headers"])
    added = [h for h in right["headers"] if h not in left_set]
    removed = [h for h in left["headers"] if h not in right_set]
    shared_left_order = [h for h in left["headers"] if h in right_set]
    shared_right_order = [h for h in right["headers"] if h in left_set]
    reordered = shared_left_order != shared_right_order

    if removed or left["duplicates"] or right["duplicates"] or right["mismatched_rows"] > 0:
        risk = "BREAKING"
    elif reordered or added:
        risk = "WARNING"
    else:
        risk = "SAFE"

    return {
        "mode": "csv-diff",
        "tool": f"SchemaDiff Mini v{VERSION}",
        "sku": PRODUCT_SKU,
        "generated_at": _utc_now_iso(),
        "baseline": left,
        "target": right,
        "added_columns": added,
        "removed_columns": removed,
        "reordered": reordered,
        "risk_level": risk,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    mode = report.get("mode", "")
    lines: List[str] = [
        f"# SchemaDiff Mini v{VERSION} — {mode.upper()} Report",
        "",
        f"- **Generated (UTC)**: `{report.get('generated_at', '')}`",
    ]

    if mode == "sqlite-summary":
        lines.extend(
            [
                f"- **Source**: `{report['source_name']}` (`{report['source_kind']}`)",
                f"- **Tables**: `{report['table_count']}` | **Total Columns**: `{report['total_columns']}` | **Indexes**: `{report['total_indexes']}`",
                f"- **Schema Fingerprint (SHA-256)**: `{report['schema_fingerprint']}`",
                "",
                "## Tables Overview",
                "",
                "| Table | Columns | Primary Keys | Indexes | Column Definitions |",
                "| :--- | :---: | :--- | :---: | :--- |",
            ]
        )
        for t in report["tables"]:
            col_desc = ", ".join(
                f"`{c['name']}` {c['type']}{' NOT NULL' if c['not_null'] else ''}" for c in t["columns"]
            )
            pks = ", ".join(t["primary_keys"]) or "—"
            lines.append(f"| `{t['table']}` | {t['column_count']} | {pks} | {t['index_count']} | {col_desc} |")

    elif mode == "csv-diff":
        b = report["baseline"]
        t = report["target"]
        lines.extend(
            [
                f"- **Baseline CSV**: `{b['name']}` ({len(b['headers'])} cols, {b['row_count']} rows)",
                f"- **Target CSV**: `{t['name']}` ({len(t['headers'])} cols, {t['row_count']} rows)",
                f"- **Contract Risk Level**: **`{report['risk_level']}`**",
                "",
                "## Header Contract Diff",
                "",
                f"- **Added Columns ({len(report['added_columns'])})**: {', '.join(f'`{c}`' for c in report['added_columns']) or 'None'}",
                f"- **Removed Columns ({len(report['removed_columns'])})**: {', '.join(f'`{c}`' for c in report['removed_columns']) or 'None'}",
                f"- **Shared Column Order Changed**: `{report['reordered']}`",
                f"- **Duplicate Headers (Baseline / Target)**: `{b['duplicates']}` / `{t['duplicates']}`",
                f"- **Row Width Mismatches (Target)**: `{t['mismatched_rows']}`",
            ]
        )

    elif mode == "demo":
        lines.append("- **Demo Bundle**: SQLite Schema Summary + CSV Header Contract Diff")
        lines.append("")
        lines.append(render_markdown(report["sqlite_summary"]).split("\n", 2)[-1])
        lines.append("")
        lines.append(render_markdown(report["csv_diff"]).split("\n", 2)[-1])
        return "\n".join(lines).rstrip() + "\n"

    lines.extend(
        [
            "",
            "---",
            f"Need full SQLite-vs-SQLite migration diffing, sampled CSV type drift, idempotent SQL rollback plans & dark HTML CI gates? "
            f"Upgrade to **SchemaDiff Pro (`LS-18`, `$99`)** or the **18-Toolkit Enterprise Vault (`LS-20`, `$199` · 5 Seats)** at {STOREFRONT_URL} "
            f"(Free online tools: {FREE_TOOLS_URL}).",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"


def run_demo() -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="schemadiff_mini_demo_") as tmp:
        td = Path(tmp)
        ddl = td / "orders_v1.sql"
        ddl.write_text(
            """
            CREATE TABLE customers (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                country TEXT DEFAULT 'US'
            );
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                customer_id INTEGER NOT NULL,
                amount_cents INTEGER NOT NULL,
                status TEXT NOT NULL
            );
            CREATE INDEX idx_orders_customer ON orders(customer_id);
            """,
            encoding="utf-8",
        )
        csv_v1 = td / "orders_v1.csv"
        csv_v1.write_text("order_id,customer_id,amount_cents,currency\n101,1,9900,USD\n102,2,19900,USD\n", encoding="utf-8")
        csv_v2 = td / "orders_v2.csv"
        csv_v2.write_text("order_id,amount_cents,customer_id,tax_code\n101,9900,1,txcd_10202003\n", encoding="utf-8")

        sql_rep = inspect_sqlite_schema(ddl)
        csv_rep = diff_csv_headers(csv_v1, csv_v2)
        return {
            "mode": "demo",
            "tool": f"SchemaDiff Mini v{VERSION}",
            "sku": PRODUCT_SKU,
            "generated_at": _utc_now_iso(),
            "sqlite_summary": sql_rep,
            "csv_diff": csv_rep,
        }


def _save_outputs(report: Dict[str, Any], out_json: Optional[str], out_md: Optional[str]) -> None:
    if out_json:
        Path(out_json).parent.mkdir(parents=True, exist_ok=True)
        Path(out_json).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if out_md:
        Path(out_md).parent.mkdir(parents=True, exist_ok=True)
        Path(out_md).write_text(render_markdown(report), encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="schemadiff_mini.py",
        description="SchemaDiff Mini (Free $0+) — Offline SQLite Schema Summary & CSV Header Contract Diff CLI",
    )
    parser.add_argument("--version", action="version", version=f"SchemaDiff Mini {VERSION} ({PRODUCT_SKU})")
    parser.add_argument("--demo", action="store_true", help="Run built-in SQLite + CSV contract diff demo")
    parser.add_argument("--sqlite", default=None, help="Path to a .db/.sqlite database or .sql DDL file to summarize")
    parser.add_argument("--csv-diff", nargs=2, metavar=("BASE_CSV", "TARGET_CSV"), help="Compare headers of two CSV files")
    parser.add_argument("--out-json", default=None, help="Write JSON report to path")
    parser.add_argument("--out-md", default=None, help="Write Markdown report to path")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        report = run_demo()
    elif args.sqlite:
        report = inspect_sqlite_schema(Path(args.sqlite))
    elif args.csv_diff:
        report = diff_csv_headers(Path(args.csv_diff[0]), Path(args.csv_diff[1]))
    else:
        parser.print_help()
        return 0

    _save_outputs(report, args.out_json, args.out_md)
    if report["mode"] == "sqlite-summary":
        print(
            f"[SchemaDiff Mini v{VERSION}] SQLite '{report['source_name']}': "
            f"{report['table_count']} tables, {report['total_columns']} cols, "
            f"{report['total_indexes']} indexes, fp={report['schema_fingerprint']}"
        )
    elif report["mode"] == "csv-diff":
        print(
            f"[SchemaDiff Mini v{VERSION}] CSV diff risk={report['risk_level']} | "
            f"added={len(report['added_columns'])} removed={len(report['removed_columns'])} reordered={report['reordered']}"
        )
    else:
        s = report["sqlite_summary"]
        c = report["csv_diff"]
        print(
            f"[SchemaDiff Mini v{VERSION} DEMO] SQLite={s['table_count']} tables (fp={s['schema_fingerprint']}) | "
            f"CSV diff risk={c['risk_level']} (added={c['added_columns']}, removed={c['removed_columns']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
