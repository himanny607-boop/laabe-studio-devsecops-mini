#!/usr/bin/env python3
"""
SQLiteVault Mini (Product 18) — Free Zero-Dependency SQLite Integrity Check,
Table/Index Overview & Atomic SHA-256 Snapshot CLI.

Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)
Website: https://laabe-studio.pages.dev/ | Free Tools: https://laabe-studio.pages.dev/tools/
Upgrade to Pro (LS-23 $89): WAL & Redundant Index Audits, EXPLAIN QUERY PLAN Advisor,
VACUUM Capacity Planner, --strict CI Gates & Zero-External-Link Dark HTML SVG Dashboards.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import time
from typing import Any, Dict, Generator, List, Optional, Sequence, Tuple

__version__ = "1.0.0"
PRODUCT_SKU = "Product18"
PRO_UPGRADE_URL = "https://laabe-studio.pages.dev/"
FREE_TOOLS_URL = "https://laabe-studio.pages.dev/tools/"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FAIL = 2


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def human_bytes(num_bytes: int) -> str:
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0 or unit == "GB":
            return f"{int(value)} B" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{int(num_bytes)} B"


def quote_ident(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


@contextlib.contextmanager
def open_sqlite(db_path: str, read_only: bool = False) -> Generator[sqlite3.Connection, None, None]:
    if read_only:
        abs_path = os.path.abspath(db_path)
        if not os.path.exists(abs_path):
            raise FileNotFoundError(f"SQLite file not found: {db_path}")
        conn = sqlite3.connect(f"file:{abs_path}?mode=ro", uri=True, timeout=20.0)
    else:
        conn = sqlite3.connect(db_path, timeout=20.0)
    try:
        conn.row_factory = sqlite3.Row
        if read_only:
            conn.execute("PRAGMA query_only = ON")
        yield conn
    finally:
        conn.close()


def _check_header(path: str) -> Tuple[bool, str]:
    if not os.path.isfile(path):
        return False, "File does not exist"
    size = os.path.getsize(path)
    if size == 0:
        return True, "Empty SQLite file"
    if size < 100:
        return False, f"File too small ({size} bytes)"
    with open(path, "rb") as handle:
        magic = handle.read(16)
    if magic != b"SQLite format 3\x00":
        return False, "Invalid SQLite3 header magic"
    return True, "Valid SQLite format 3 header"


def check_database(db_path: str) -> Dict[str, Any]:
    """Run lightweight integrity check plus table row counts & index overview."""
    if not os.path.isfile(db_path):
        raise FileNotFoundError(f"Database file not found: {db_path}")

    started = time.perf_counter()
    header_ok, header_msg = _check_header(db_path)
    db_bytes = os.path.getsize(db_path)
    wal_bytes = os.path.getsize(db_path + "-wal") if os.path.isfile(db_path + "-wal") else 0

    if not header_ok:
        return {
            "tool": "SQLiteVault Mini",
            "version": __version__,
            "timestamp_utc": utc_now_iso(),
            "database_name": os.path.basename(db_path),
            "db_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "header_ok": False,
            "integrity_ok": False,
            "integrity_messages": [header_msg],
            "journal_mode": "unknown",
            "page_size": 0,
            "page_count": 0,
            "freelist_count": 0,
            "fragmentation_pct": 0.0,
            "tables": [],
            "total_rows": 0,
            "total_indexes": 0,
            "status": "FAIL",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }

    with open_sqlite(db_path, read_only=True) as conn:
        page_size = int((conn.execute("PRAGMA page_size").fetchone() or [4096])[0] or 4096)
        page_count = int((conn.execute("PRAGMA page_count").fetchone() or [0])[0] or 0)
        freelist_count = int((conn.execute("PRAGMA freelist_count").fetchone() or [0])[0] or 0)
        journal_mode = str((conn.execute("PRAGMA journal_mode").fetchone() or ["delete"])[0]).lower()

        try:
            check_rows = [str(r[0]) for r in conn.execute("PRAGMA integrity_check").fetchall()]
        except sqlite3.DatabaseError as exc:
            check_rows = [f"DatabaseError: {exc}"]
        integrity_ok = len(check_rows) == 1 and check_rows[0].lower() == "ok"

        tables: List[Dict[str, Any]] = []
        total_indexes = 0
        if integrity_ok:
            tbl_rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            for r in tbl_rows:
                tname = str(r["name"])
                qt = quote_ident(tname)
                row_count = int(conn.execute(f"SELECT COUNT(*) FROM {qt}").fetchone()[0])
                idx_rows = conn.execute(f"PRAGMA index_list({qt})").fetchall()
                idx_names = [str(ix["name"]) for ix in idx_rows]
                total_indexes += len(idx_names)
                tables.append(
                    {
                        "name": tname,
                        "row_count": row_count,
                        "index_count": len(idx_names),
                        "indexes": idx_names,
                    }
                )

    frag_pct = round((freelist_count / page_count * 100.0), 2) if page_count > 0 else 0.0
    return {
        "tool": "SQLiteVault Mini",
        "version": __version__,
        "timestamp_utc": utc_now_iso(),
        "database_name": os.path.basename(db_path),
        "db_bytes": db_bytes,
        "wal_bytes": wal_bytes,
        "header_ok": True,
        "integrity_ok": integrity_ok,
        "integrity_messages": check_rows[:10],
        "journal_mode": journal_mode,
        "page_size": page_size,
        "page_count": page_count,
        "freelist_count": freelist_count,
        "fragmentation_pct": frag_pct,
        "tables": tables,
        "total_rows": sum(t["row_count"] for t in tables),
        "total_indexes": total_indexes,
        "status": "PASS" if integrity_ok else "FAIL",
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def create_atomic_snapshot(db_path: str, dest_path: str) -> Dict[str, Any]:
    """Create a verified atomic online SQLite snapshot and return its SHA-256 digest."""
    if not os.path.isfile(db_path):
        raise FileNotFoundError(f"Source database not found: {db_path}")

    started = time.perf_counter()
    dest_abs = os.path.abspath(dest_path)
    dest_dir = os.path.dirname(dest_abs) or "."
    os.makedirs(dest_dir, exist_ok=True)
    tmp_path = os.path.join(dest_dir, f".{os.path.basename(dest_abs)}.tmp.{os.getpid()}")

    try:
        with open_sqlite(db_path, read_only=True) as src_conn:
            with open_sqlite(tmp_path, read_only=False) as dst_conn:
                src_conn.backup(dst_conn)
                dst_conn.commit()
        with open_sqlite(tmp_path, read_only=True) as ver_conn:
            rows = [str(r[0]) for r in ver_conn.execute("PRAGMA integrity_check").fetchall()]
            if not (len(rows) == 1 and rows[0].lower() == "ok"):
                raise RuntimeError(f"Snapshot integrity check failed: {rows[:3]}")
        os.replace(tmp_path, dest_abs)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise

    return {
        "snapshot_name": os.path.basename(dest_abs),
        "snapshot_bytes": os.path.getsize(dest_abs),
        "snapshot_sha256": sha256_file(dest_abs),
        "integrity_ok": True,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def run_demo(out_dir: Optional[str] = None) -> Dict[str, Any]:
    """Generate a sample SQLite DB, inspect integrity/tables/indexes & create an atomic SHA-256 snapshot."""
    created_temp: Optional[tempfile.TemporaryDirectory] = None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        work_dir = out_dir
    else:
        created_temp = tempfile.TemporaryDirectory()
        work_dir = created_temp.name

    try:
        db_file = os.path.join(work_dir, "mini_demo.sqlite")
        snap_file = os.path.join(work_dir, "mini_demo.snapshot.sqlite")
        for p in (db_file, db_file + "-wal", db_file + "-shm", snap_file):
            if os.path.exists(p):
                os.remove(p)

        with open_sqlite(db_file, read_only=False) as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL)")
            conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, amount_cents INTEGER)")
            conn.execute("CREATE INDEX idx_users_email ON users(email)")
            conn.executemany(
                "INSERT INTO users(id, email) VALUES (?, ?)",
                [(i, f"member{i}@example.test") for i in range(1, 26)],
            )
            conn.executemany(
                "INSERT INTO orders(id, user_id, amount_cents) VALUES (?, ?, ?)",
                [(i, (i % 25) + 1, 2900 + i * 10) for i in range(1, 61)],
            )
            conn.commit()

        report = check_database(db_file)
        report["snapshot"] = create_atomic_snapshot(db_file, snap_file)
        report["demo_mode"] = True
        return report
    finally:
        if created_temp is not None:
            created_temp.cleanup()


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# SQLiteVault Mini Report — `{report.get('database_name', 'database.sqlite')}`",
        "",
        f"- **Status**: **{report.get('status')}** (`integrity_ok={report.get('integrity_ok')}`)",
        f"- **Timestamp (UTC)**: `{report.get('timestamp_utc')}`",
        f"- **Size**: `{human_bytes(int(report.get('db_bytes', 0)))}` (WAL: `{human_bytes(int(report.get('wal_bytes', 0)))}`)",
        f"- **Journal Mode**: `{report.get('journal_mode')}` | **Page Size**: `{report.get('page_size')} B` | **Fragmentation**: `{report.get('fragmentation_pct')}%`",
        f"- **Totals**: `{len(report.get('tables', []))} tables` · `{report.get('total_rows', 0)} rows` · `{report.get('total_indexes', 0)} indexes`",
        "",
        "## Table & Index Overview",
        "",
        "| Table | Rows | Indexes |",
        "| :--- | ---: | ---: |",
    ]
    for tbl in report.get("tables", []):
        lines.append(f"| `{tbl['name']}` | {tbl['row_count']:,} | {tbl['index_count']} |")
    if not report.get("tables"):
        lines.append("| *(none)* | 0 | 0 |")

    snap = report.get("snapshot")
    if snap:
        lines.extend(
            [
                "",
                "## Atomic Snapshot (Verified)",
                "",
                f"- **Snapshot File**: `{snap['snapshot_name']}` ({human_bytes(int(snap['snapshot_bytes']))})",
                f"- **SHA-256**: `{snap['snapshot_sha256']}`",
            ]
        )

    lines.extend(
        [
            "",
            "---",
            f"Need `EXPLAIN QUERY PLAN` index advisor, `VACUUM` capacity planning, `--strict` CI gates & dark HTML SVG dashboards? Upgrade to **SQLiteVault Pro (`LS-23`, `$89`)** at {PRO_UPGRADE_URL} · Try free online tools at {FREE_TOOLS_URL}",
            "",
        ]
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sqlitevault_mini.py",
        description="SQLiteVault Mini (Free) — Lightweight SQLite Integrity Check, Table/Index Overview & Atomic SHA-256 Snapshot CLI.",
    )
    parser.add_argument("db", nargs="?", help="Path to SQLite database file.")
    parser.add_argument("--snapshot", metavar="DEST", help="Write an atomic verified online snapshot to DEST and compute SHA-256.")
    parser.add_argument("--demo", action="store_true", help="Run a self-contained offline demo.")
    parser.add_argument("--demo-dir", help="Optional output directory to persist --demo files.")
    parser.add_argument("--json", action="store_true", help="Output JSON report.")
    parser.add_argument("--markdown", action="store_true", help="Output Markdown report.")
    parser.add_argument("--version", action="version", version=f"SQLiteVault Mini {__version__} ({PRODUCT_SKU})")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.demo:
            report = run_demo(out_dir=args.demo_dir)
        elif args.db:
            report = check_database(args.db)
            if args.snapshot:
                if not report["integrity_ok"]:
                    raise RuntimeError("Refusing to snapshot a database that failed integrity_check.")
                report["snapshot"] = create_atomic_snapshot(args.db, args.snapshot)
        else:
            parser.print_help()
            return EXIT_ERROR

        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        elif args.markdown:
            print(render_markdown(report))
        else:
            print(
                f"[SQLiteVault Mini v{__version__}] {report['database_name']} — "
                f"Status: {report['status']} | Mode: {report['journal_mode']} | "
                f"Tables: {len(report['tables'])} | Rows: {report['total_rows']} | "
                f"Indexes: {report['total_indexes']} | Frag: {report['fragmentation_pct']}%"
            )
            if report.get("snapshot"):
                snap = report["snapshot"]
                print(f"  Snapshot: {snap['snapshot_name']} | SHA-256: {snap['snapshot_sha256']}")
            print(f"  Upgrade to SQLiteVault Pro (LS-23 $89): {PRO_UPGRADE_URL}")

        return EXIT_OK if report["status"] == "PASS" else EXIT_FAIL
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
