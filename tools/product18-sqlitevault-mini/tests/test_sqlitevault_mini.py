#!/usr/bin/env python3
"""Unit test suite for SQLiteVault Mini (Product 18)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import sqlitevault_mini as mini


def _make_db(path: str) -> None:
    with mini.open_sqlite(path, read_only=False) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, sku TEXT NOT NULL, price_cents INTEGER)")
        conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, kind TEXT NOT NULL)")
        conn.execute("CREATE INDEX idx_products_sku ON products(sku)")
        conn.executemany(
            "INSERT INTO products(id, sku, price_cents) VALUES (?, ?, ?)",
            [(1, "LS-23", 8900), (2, "LS-24", 9900), (3, "LS-20", 19900)],
        )
        conn.executemany(
            "INSERT INTO events(id, kind) VALUES (?, ?)",
            [(i, "view") for i in range(1, 21)],
        )
        conn.commit()


class TestSQLiteVaultMini(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "sample.sqlite")
        _make_db(self.db_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = mini.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_human_bytes(self) -> None:
        self.assertEqual(mini.human_bytes(0), "0 B")
        self.assertEqual(mini.human_bytes(2048), "2.00 KB")

    def test_quote_ident(self) -> None:
        self.assertEqual(mini.quote_ident('a"b'), '"a""b"')

    def test_sha256_file_matches(self) -> None:
        p = os.path.join(self.tmp.name, "f.bin")
        with open(p, "wb") as f:
            f.write(b"hello-sqlitevault-mini")
        self.assertEqual(len(mini.sha256_file(p)), 64)

    def test_check_healthy_database(self) -> None:
        res = mini.check_database(self.db_path)
        self.assertTrue(res["header_ok"])
        self.assertTrue(res["integrity_ok"])
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["journal_mode"], "wal")
        self.assertEqual(len(res["tables"]), 2)
        self.assertEqual(res["total_rows"], 23)
        self.assertGreaterEqual(res["total_indexes"], 1)

    def test_check_table_details(self) -> None:
        res = mini.check_database(self.db_path)
        by_name = {t["name"]: t for t in res["tables"]}
        self.assertEqual(by_name["products"]["row_count"], 3)
        self.assertIn("idx_products_sku", by_name["products"]["indexes"])
        self.assertEqual(by_name["events"]["row_count"], 20)

    def test_check_invalid_header_fails(self) -> None:
        bad = os.path.join(self.tmp.name, "invalid.sqlite")
        with open(bad, "wb") as f:
            f.write(b"NOT_SQLITE" * 20)
        res = mini.check_database(bad)
        self.assertFalse(res["header_ok"])
        self.assertFalse(res["integrity_ok"])
        self.assertEqual(res["status"], "FAIL")

    def test_check_tiny_corrupt_file_fails(self) -> None:
        tiny = os.path.join(self.tmp.name, "tiny.sqlite")
        with open(tiny, "wb") as f:
            f.write(b"12345")
        res = mini.check_database(tiny)
        self.assertFalse(res["header_ok"])
        self.assertEqual(res["status"], "FAIL")

    def test_check_missing_file_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            mini.check_database(os.path.join(self.tmp.name, "missing.sqlite"))

    def test_create_atomic_snapshot_verifies_and_hashes(self) -> None:
        snap_path = os.path.join(self.tmp.name, "snaps", "copy.sqlite")
        snap = mini.create_atomic_snapshot(self.db_path, snap_path)
        self.assertTrue(os.path.isfile(snap_path))
        self.assertTrue(snap["integrity_ok"])
        self.assertEqual(snap["snapshot_sha256"], mini.sha256_file(snap_path))
        chk = mini.check_database(snap_path)
        self.assertEqual(chk["total_rows"], 23)

    def test_create_snapshot_missing_source_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            mini.create_atomic_snapshot(os.path.join(self.tmp.name, "no.db"), os.path.join(self.tmp.name, "out.db"))

    def test_run_demo_ephemeral(self) -> None:
        res = mini.run_demo()
        self.assertEqual(res["status"], "PASS")
        self.assertTrue(res["demo_mode"])
        self.assertEqual(res["total_rows"], 85)
        self.assertIn("snapshot", res)
        self.assertEqual(len(res["snapshot"]["snapshot_sha256"]), 64)

    def test_run_demo_persisted_dir(self) -> None:
        out_dir = os.path.join(self.tmp.name, "demo_saved")
        res = mini.run_demo(out_dir=out_dir)
        self.assertEqual(res["status"], "PASS")
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "mini_demo.sqlite")))
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "mini_demo.snapshot.sqlite")))

    def test_render_markdown_contains_tables_and_upgrade_links(self) -> None:
        res = mini.check_database(self.db_path)
        md = mini.render_markdown(res)
        self.assertIn("# SQLiteVault Mini Report", md)
        self.assertIn("| `products` | 3 |", md)
        self.assertIn("https://laabe-studio.pages.dev/", md)
        self.assertIn("https://laabe-studio.pages.dev/tools/", md)

    def test_cli_json_output(self) -> None:
        code, out, _ = self._run_cli([self.db_path, "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["status"], "PASS")
        self.assertEqual(data["total_rows"], 23)

    def test_cli_markdown_with_snapshot(self) -> None:
        snap = os.path.join(self.tmp.name, "cli_snap.sqlite")
        code, out, _ = self._run_cli([self.db_path, "--snapshot", snap, "--markdown"])
        self.assertEqual(code, 0)
        self.assertIn("## Atomic Snapshot", out)
        self.assertTrue(os.path.isfile(snap))

    def test_cli_demo_json(self) -> None:
        code, out, _ = self._run_cli(["--demo", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertTrue(data["demo_mode"])
        self.assertEqual(data["status"], "PASS")

    def test_cli_text_output(self) -> None:
        code, out, _ = self._run_cli([self.db_path])
        self.assertEqual(code, 0)
        self.assertIn("SQLiteVault Mini", out)
        self.assertIn("LS-23", out)

    def test_cli_corrupt_db_exits_2(self) -> None:
        bad = os.path.join(self.tmp.name, "bad.sqlite")
        with open(bad, "wb") as f:
            f.write(b"CORRUPT_HEADER" * 20)
        code, _, _ = self._run_cli([bad, "--json"])
        self.assertEqual(code, 2)

    def test_cli_no_args_exits_1(self) -> None:
        code, _, _ = self._run_cli([])
        self.assertEqual(code, 1)

    def test_cli_refuses_snapshot_on_corrupt_db(self) -> None:
        bad = os.path.join(self.tmp.name, "bad2.sqlite")
        with open(bad, "wb") as f:
            f.write(b"CORRUPT_HEADER" * 20)
        code, _, err = self._run_cli([bad, "--snapshot", os.path.join(self.tmp.name, "s.sqlite")])
        self.assertEqual(code, 1)
        self.assertIn("ERROR:", err)


if __name__ == "__main__":
    unittest.main()
