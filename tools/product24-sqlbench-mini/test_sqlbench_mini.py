"""Automated unit test suite for SQLBench Mini (Product 24)."""

from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import sqlbench_mini as mini


def _build_db(path: Path, *, wal: bool = False) -> Path:
    conn = sqlite3.connect(str(path))
    try:
        if wal:
            conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(
            """
            CREATE TABLE accounts (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL,
                tier TEXT NOT NULL
            );
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                account_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX idx_accounts_email ON accounts (email);
            """
        )
        conn.executemany(
            "INSERT INTO accounts VALUES (?, ?, ?)",
            [(i, f"u{i}@example.org", "pro" if i % 2 == 0 else "free") for i in range(1, 51)],
        )
        conn.executemany(
            "INSERT INTO orders VALUES (?, ?, ?, ?)",
            [(i, (i % 50) + 1, "paid" if i % 3 else "open", f"2026-04-{(i % 28)+1:02d}") for i in range(1, 151)],
        )
        conn.commit()
    finally:
        conn.close()
    return path


class TestSQLBenchMini(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = _build_db(Path(self.tmp.name) / "mini.db")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_01_missing_db_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            mini.audit_sqlite(Path(self.tmp.name) / "nope.db")

    def test_02_in_memory_db_audit(self) -> None:
        rep = mini.audit_sqlite(":memory:", [])
        self.assertTrue(rep.sqlite_version.startswith("3."))
        self.assertEqual(rep.database, ":memory:")

    def test_03_indexed_query_has_zero_scans(self) -> None:
        rep = mini.audit_sqlite(
            self.db_path,
            [("by_email", "SELECT id FROM accounts WHERE email = 'u5@example.org'")],
            include_pragmas=False,
        )
        self.assertEqual(rep.total_full_scans, 0)
        self.assertEqual(rep.queries[0].status, "OK")
        self.assertEqual(rep.health_score, 100.0)
        self.assertEqual(rep.grade, "A")

    def test_04_unindexed_query_flags_full_table_scan(self) -> None:
        rep = mini.audit_sqlite(
            self.db_path,
            [("by_status", "SELECT id FROM orders WHERE status = 'open'")],
            include_pragmas=False,
        )
        self.assertEqual(rep.total_full_scans, 1)
        self.assertEqual(rep.queries[0].full_scans, ["orders"])
        self.assertEqual(rep.queries[0].status, "WARN")

    def test_05_order_by_flags_temp_btree(self) -> None:
        rep = mini.audit_sqlite(
            self.db_path,
            [("sorted", "SELECT id FROM orders WHERE status = 'paid' ORDER BY created_at DESC")],
            include_pragmas=False,
        )
        self.assertGreaterEqual(rep.total_full_scans, 1)
        self.assertGreaterEqual(rep.total_temp_btrees, 1)

    def test_06_pragma_detects_non_wal_and_fk_off(self) -> None:
        rep = mini.audit_sqlite(self.db_path, [])
        by_name = {p.pragma: p for p in rep.pragmas}
        self.assertEqual(by_name["journal_mode"].status, "WARN")
        self.assertEqual(by_name["foreign_keys"].status, "WARN")
        self.assertEqual(by_name["cache_size"].status, "WARN")

    def test_07_pragma_passes_when_tuned(self) -> None:
        wal_db = _build_db(Path(self.tmp.name) / "wal.db", wal=True)
        conn = sqlite3.connect(str(wal_db))
        try:
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA cache_size = -32000")
            rep = mini.audit_sqlite(wal_db, [], conn=conn)
            self.assertEqual(rep.pragma_warnings, 0)
            self.assertEqual(rep.health_score, 100.0)
        finally:
            conn.close()

    def test_08_synchronous_off_triggers_warn(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("PRAGMA synchronous = OFF")
            checks = {p.pragma: p for p in mini.check_pragmas(conn)}
            self.assertEqual(checks["synchronous"].status, "WARN")
        finally:
            conn.close()

    def test_09_sql_syntax_error_handled_cleanly(self) -> None:
        rep = mini.audit_sqlite(
            self.db_path,
            [("bad", "SELECT * FROM missing_tbl")],
            include_pragmas=False,
        )
        self.assertEqual(rep.queries[0].status, "ERROR")
        self.assertFalse(rep.gate_passed)

    def test_10_strict_mode_fails_on_scan(self) -> None:
        rep = mini.audit_sqlite(
            self.db_path,
            [("scan_q", "SELECT id FROM orders WHERE status = 'open'")],
            include_pragmas=False,
            strict=True,
        )
        self.assertFalse(rep.gate_passed)
        self.assertTrue(any("FULL TABLE SCAN" in f for f in rep.gate_failures))

    def test_11_strict_mode_passes_clean_indexed_without_pragmas(self) -> None:
        rep = mini.audit_sqlite(
            self.db_path,
            [("ok_q", "SELECT id FROM accounts WHERE email = 'u1@example.org'")],
            include_pragmas=False,
            strict=True,
        )
        self.assertTrue(rep.gate_passed)

    def test_12_strict_mode_fails_on_pragma_warnings(self) -> None:
        rep = mini.audit_sqlite(self.db_path, [], include_pragmas=True, strict=True)
        self.assertFalse(rep.gate_passed)
        self.assertGreaterEqual(len(rep.gate_failures), 2)

    def test_13_split_sql_statements_named_and_unnamed(self) -> None:
        text = """
        -- @name: q_first
        SELECT id FROM accounts WHERE email = 'a;b';

        SELECT id FROM orders;
        """
        stmts = mini.split_sql_statements(text)
        self.assertEqual(len(stmts), 2)
        self.assertEqual(stmts[0][0], "q_first")
        self.assertIn("'a;b'", stmts[0][1])
        self.assertEqual(stmts[1][0], "query_2")

    def test_14_split_sql_statements_without_trailing_semicolon(self) -> None:
        stmts = mini.split_sql_statements("SELECT 1")
        self.assertEqual(stmts, [("query_1", "SELECT 1")])

    def test_15_compute_grade_boundaries(self) -> None:
        self.assertEqual(mini.compute_grade(92), "A")
        self.assertEqual(mini.compute_grade(84), "B")
        self.assertEqual(mini.compute_grade(75), "C")
        self.assertEqual(mini.compute_grade(61), "D")
        self.assertEqual(mini.compute_grade(25), "F")

    def test_16_render_text_format(self) -> None:
        rep = mini.audit_sqlite(self.db_path, [("s", "SELECT id FROM orders WHERE status = 'paid'")])
        txt = mini.render_text(rep)
        self.assertIn("SQLBench Mini v1.0.0", txt)
        self.assertIn("FULL TABLE SCAN on orders", txt)
        self.assertIn("[PRAGMA Check]", txt)

    def test_17_render_json_format(self) -> None:
        rep = mini.audit_sqlite(self.db_path, [("s", "SELECT id FROM orders WHERE status = 'paid'")])
        data = json.loads(mini.render_json(rep))
        self.assertEqual(data["tool"], "SQLBench Mini")
        self.assertEqual(data["summary"]["full_table_scans"], 1)
        self.assertEqual(data["queries"][0]["status"], "WARN")

    def test_18_render_markdown_format(self) -> None:
        rep = mini.audit_sqlite(self.db_path, [("s", "SELECT id FROM orders WHERE status = 'paid'")])
        md = mini.render_markdown(rep)
        self.assertIn("# SQLBench Mini — SQLite Audit Report", md)
        self.assertIn("| PRAGMA | Status |", md)
        self.assertIn("| Query | Status |", md)

    def test_19_cli_json_output_and_exit_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(
                [
                    str(self.db_path),
                    "--query",
                    "SELECT id FROM accounts WHERE email = 'u1@example.org'",
                    "--no-pragmas",
                    "--strict",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["summary"]["gate_passed"])

    def test_20_cli_strict_exit_1_on_full_scan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(
                [
                    str(self.db_path),
                    "--query",
                    "SELECT id FROM orders WHERE status = 'open'",
                    "--no-pragmas",
                    "--strict",
                ]
            )
        self.assertEqual(rc, 1)
        self.assertIn("CI Gate Failures", buf.getvalue())

    def test_21_cli_sql_file_and_markdown_out(self) -> None:
        sql_path = Path(self.tmp.name) / "q.sql"
        sql_path.write_text("-- @name: my_q\nSELECT id FROM orders WHERE status = 'open';\n", encoding="utf-8")
        out_md = Path(self.tmp.name) / "report.md"
        rc = mini.main(
            [
                str(self.db_path),
                "--sql-file",
                str(sql_path),
                "--format",
                "markdown",
                "--out",
                str(out_md),
            ]
        )
        self.assertEqual(rc, 0)
        self.assertTrue(out_md.exists())
        self.assertIn("`my_q`", out_md.read_text(encoding="utf-8"))

    def test_22_cli_missing_db_returns_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = mini.main([str(Path(self.tmp.name) / "missing.db")])
        self.assertEqual(rc, 2)
        self.assertIn("not found", err.getvalue())

    def test_23_health_score_clamped_at_zero(self) -> None:
        queries = [(f"q{i}", "SELECT * FROM orders WHERE status = 'paid' ORDER BY created_at") for i in range(10)]
        rep = mini.audit_sqlite(self.db_path, queries)
        self.assertEqual(rep.health_score, 0.0)
        self.assertEqual(rep.grade, "F")

    def test_24_multiple_queries_mixed_results(self) -> None:
        queries = [
            ("ok", "SELECT id FROM accounts WHERE email = 'u2@example.org'"),
            ("bad", "SELECT id FROM orders WHERE status = 'paid'"),
        ]
        rep = mini.audit_sqlite(self.db_path, queries, include_pragmas=False)
        self.assertEqual(len(rep.queries), 2)
        self.assertEqual(rep.queries[0].status, "OK")
        self.assertEqual(rep.queries[1].status, "WARN")


if __name__ == "__main__":
    unittest.main()
