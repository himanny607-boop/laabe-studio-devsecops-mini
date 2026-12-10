#!/usr/bin/env python3
"""Automated unit tests for SchemaDiff Mini (Product 16) — 16 test cases."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import schemadiff_mini as mini  # noqa: E402


class TestSchemaDiffMini(unittest.TestCase):
    def test_01_inspect_sql_ddl_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ddl = Path(tmp) / "app.sql"
            ddl.write_text(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);\n"
                "CREATE INDEX idx_users_email ON users(email);\n",
                encoding="utf-8",
            )
            rep = mini.inspect_sqlite_schema(ddl)
            self.assertEqual(rep["source_kind"], "sql_ddl")
            self.assertEqual(rep["table_count"], 1)
            self.assertEqual(rep["total_columns"], 2)
            self.assertEqual(rep["total_indexes"], 1)
            self.assertEqual(rep["tables"][0]["primary_keys"], ["id"])

    def test_02_inspect_physical_sqlite_db_matches_ddl_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ddl_txt = "CREATE TABLE items (id INTEGER PRIMARY KEY, sku TEXT NOT NULL, price REAL);"
            ddl_p = Path(tmp) / "schema.sql"
            ddl_p.write_text(ddl_txt, encoding="utf-8")
            db_p = Path(tmp) / "schema.db"
            conn = sqlite3.connect(str(db_p))
            conn.executescript(ddl_txt)
            conn.commit()
            conn.close()
            r_sql = mini.inspect_sqlite_schema(ddl_p)
            r_db = mini.inspect_sqlite_schema(db_p)
            self.assertEqual(r_db["source_kind"], "sqlite_db")
            self.assertEqual(r_sql["schema_fingerprint"], r_db["schema_fingerprint"])

    def test_03_inspect_missing_sqlite_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            mini.inspect_sqlite_schema(Path("/nonexistent_schemadiff_mini_999.db"))

    def test_04_csv_diff_identical_is_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.csv"
            b = Path(tmp) / "b.csv"
            a.write_text("id,name,score\n1,Alice,95\n", encoding="utf-8")
            b.write_text("id,name,score\n1,Alice,98\n2,Bob,88\n", encoding="utf-8")
            rep = mini.diff_csv_headers(a, b)
            self.assertEqual(rep["risk_level"], "SAFE")
            self.assertEqual(rep["added_columns"], [])
            self.assertEqual(rep["removed_columns"], [])
            self.assertFalse(rep["reordered"])

    def test_05_csv_diff_added_column_is_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.csv"
            b = Path(tmp) / "b.csv"
            a.write_text("id,name\n1,Alice\n", encoding="utf-8")
            b.write_text("id,name,region\n1,Alice,US\n", encoding="utf-8")
            rep = mini.diff_csv_headers(a, b)
            self.assertEqual(rep["risk_level"], "WARNING")
            self.assertEqual(rep["added_columns"], ["region"])

    def test_06_csv_diff_removed_column_is_breaking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.csv"
            b = Path(tmp) / "b.csv"
            a.write_text("id,name,legacy_col\n1,Alice,x\n", encoding="utf-8")
            b.write_text("id,name\n1,Alice\n", encoding="utf-8")
            rep = mini.diff_csv_headers(a, b)
            self.assertEqual(rep["risk_level"], "BREAKING")
            self.assertEqual(rep["removed_columns"], ["legacy_col"])

    def test_07_csv_diff_reordered_headers_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.csv"
            b = Path(tmp) / "b.csv"
            a.write_text("id,email,country\n1,a@b.c,US\n", encoding="utf-8")
            b.write_text("id,country,email\n1,US,a@b.c\n", encoding="utf-8")
            rep = mini.diff_csv_headers(a, b)
            self.assertTrue(rep["reordered"])
            self.assertEqual(rep["risk_level"], "WARNING")

    def test_08_csv_diff_duplicate_header_is_breaking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.csv"
            b = Path(tmp) / "b.csv"
            a.write_text("id,name\n1,A\n", encoding="utf-8")
            b.write_text("id,name,name\n1,A,B\n", encoding="utf-8")
            rep = mini.diff_csv_headers(a, b)
            self.assertEqual(rep["risk_level"], "BREAKING")
            self.assertEqual(rep["target"]["duplicates"], ["name"])

    def test_09_csv_diff_row_width_mismatch_is_breaking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.csv"
            b = Path(tmp) / "b.csv"
            a.write_text("id,name\n1,A\n", encoding="utf-8")
            b.write_text("id,name\n1,A,EXTRA_CELL\n", encoding="utf-8")
            rep = mini.diff_csv_headers(a, b)
            self.assertEqual(rep["risk_level"], "BREAKING")
            self.assertEqual(rep["target"]["mismatched_rows"], 1)

    def test_10_csv_diff_empty_csv_graceful(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "empty.csv"
            b = Path(tmp) / "b.csv"
            a.write_text("", encoding="utf-8")
            b.write_text("id\n1\n", encoding="utf-8")
            rep = mini.diff_csv_headers(a, b)
            self.assertEqual(rep["added_columns"], ["id"])

    def test_11_run_demo_returns_both_sections(self) -> None:
        rep = mini.run_demo()
        self.assertEqual(rep["mode"], "demo")
        self.assertEqual(rep["sqlite_summary"]["table_count"], 2)
        self.assertEqual(rep["csv_diff"]["risk_level"], "BREAKING")

    def test_12_render_markdown_sqlite_and_csv(self) -> None:
        demo = mini.run_demo()
        md_sql = mini.render_markdown(demo["sqlite_summary"])
        md_csv = mini.render_markdown(demo["csv_diff"])
        md_demo = mini.render_markdown(demo)
        self.assertIn("Tables Overview", md_sql)
        self.assertIn("Header Contract Diff", md_csv)
        self.assertIn("https://laabe-studio.pages.dev/", md_demo)

    def test_13_cli_demo_exports_json_and_md(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "demo.json"
            out_md = Path(tmp) / "demo.md"
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "schemadiff_mini.py"),
                    "--demo",
                    "--out-json",
                    str(out_json),
                    "--out-md",
                    str(out_md),
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertTrue(out_json.exists())
            self.assertTrue(out_md.exists())
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["mode"], "demo")

    def test_14_cli_sqlite_flag_works(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ddl = Path(tmp) / "t.sql"
            ddl.write_text("CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT);", encoding="utf-8")
            out_json = Path(tmp) / "s.json"
            rc = mini.main(["--sqlite", str(ddl), "--out-json", str(out_json)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out_json.read_text(encoding="utf-8"))["table_count"], 1)

    def test_15_cli_csv_diff_flag_works(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.csv"
            b = Path(tmp) / "b.csv"
            a.write_text("k,v\n1,2\n", encoding="utf-8")
            b.write_text("k,v,z\n1,2,3\n", encoding="utf-8")
            out_md = Path(tmp) / "diff.md"
            rc = mini.main(["--csv-diff", str(a), str(b), "--out-md", str(out_md)])
            self.assertEqual(rc, 0)
            self.assertIn("WARNING", out_md.read_text(encoding="utf-8"))

    def test_16_self_source_zero_restricted_keywords(self) -> None:
        restricted = re.compile(
            "".join(
                [
                    r"\b(",
                    "a", "p", "i", "[_-]?", "k", "e", "y|",
                    "a", "c", "c", "e", "s", "s", "[_-]?", "t", "o", "k", "e", "n|",
                    "s", "e", "c", "r", "e", "t", "[_-]?", "k", "e", "y|",
                    "p", "r", "i", "v", "a", "t", "e", "[_-]?", "k", "e", "y|",
                    "c", "l", "i", "e", "n", "t", "[_-]?", "s", "e", "c", "r", "e", "t|",
                    "p", "a", "s", "s", "w", "o", "r", "d|",
                    "p", "a", "s", "s", "w", "d|",
                    "c", "v", "v|",
                    "c", "v", "c",
                    r")\b",
                ]
            ),
            re.IGNORECASE,
        )
        src = (ROOT / "schemadiff_mini.py").read_text(encoding="utf-8")
        self.assertEqual(len(restricted.findall(src)), 0)


if __name__ == "__main__":
    unittest.main()
