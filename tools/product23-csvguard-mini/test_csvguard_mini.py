"""Automated unit tests for CSVGuard Mini (Product 23)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from csvguard_mini import (
    __product__,
    __version__,
    audit_csv,
    main,
    render_json,
    render_markdown,
    render_text,
)


class TestCSVGuardMini(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_csv(self, name: str, body: str) -> Path:
        p = self.root / name
        p.write_text(body, encoding="utf-8")
        return p

    def test_metadata(self) -> None:
        self.assertEqual(__product__, "CSVGuard Mini")
        self.assertEqual(__version__, "1.0.0")

    def test_clean_csv_passes_with_score_100(self) -> None:
        p = self._write_csv("clean.csv", "id,email,amount\n1,a@example.com,10\n2,b@example.com,20\n")
        rep = audit_csv(p, required_columns=["id", "email"], primary_key=["id"])
        self.assertTrue(rep.passed)
        self.assertEqual(rep.total_rows, 2)
        self.assertEqual(rep.duplicate_count, 0)
        self.assertEqual(rep.total_missing_cells, 0)
        self.assertEqual(rep.quality_score, 100.0)
        self.assertEqual(rep.quality_grade, "A")

    def test_utf8_bom_header_handled(self) -> None:
        p = self._write_csv("bom.csv", "\ufefforder_id,status\n101,paid\n102,open\n")
        rep = audit_csv(p, required_columns=["order_id"], primary_key=["order_id"])
        self.assertTrue(rep.passed)
        self.assertEqual(rep.headers, ["order_id", "status"])

    def test_missing_required_columns_detected(self) -> None:
        p = self._write_csv("cols.csv", "id,name\n1,Alice\n")
        rep = audit_csv(p, required_columns=["id", "email", "region"])
        self.assertFalse(rep.passed)
        self.assertEqual(rep.missing_columns, ["email", "region"])
        self.assertLess(rep.quality_score, 80.0)

    def test_missing_primary_key_column_flagged(self) -> None:
        p = self._write_csv("nopk.csv", "a,b\n1,2\n")
        rep = audit_csv(p, primary_key=["order_id"])
        self.assertFalse(rep.passed)
        self.assertIn("order_id", rep.missing_columns)

    def test_missing_value_counts_and_rates(self) -> None:
        p = self._write_csv(
            "nulls.csv",
            "id,email,notes\n1,a@example.com,\n2,,hello\n3,c@example.com,   \n4,,\n",
        )
        rep = audit_csv(p)
        self.assertEqual(rep.total_rows, 4)
        self.assertEqual(rep.missing_value_counts["id"], 0)
        self.assertEqual(rep.missing_value_counts["email"], 2)
        self.assertEqual(rep.missing_value_counts["notes"], 3)
        self.assertEqual(rep.missing_value_rates_pct["email"], 50.0)
        self.assertEqual(rep.missing_value_rates_pct["notes"], 75.0)
        self.assertEqual(rep.total_missing_cells, 5)

    def test_single_primary_key_duplicate_detection(self) -> None:
        p = self._write_csv(
            "dups.csv",
            "id,name\n100,Alice\n101,Bob\n100,AliceDup\n101,BobDup\n",
        )
        rep = audit_csv(p, primary_key=["id"])
        self.assertFalse(rep.passed)
        self.assertEqual(rep.duplicate_count, 2)
        self.assertEqual(rep.duplicates[0].row_number, 4)
        self.assertEqual(rep.duplicates[0].first_seen_row, 2)
        self.assertEqual(rep.duplicates[0].key_value, "100")

    def test_composite_primary_key_duplicate_detection(self) -> None:
        p = self._write_csv(
            "comp.csv",
            "tenant,uid,val\nT1,U1,10\nT1,U2,20\nT2,U1,30\nT1,U1,40\n",
        )
        rep = audit_csv(p, primary_key=["tenant", "uid"])
        self.assertFalse(rep.passed)
        self.assertEqual(rep.duplicate_count, 1)
        self.assertEqual(rep.duplicates[0].key_value, "T1|U1")
        self.assertEqual(rep.duplicates[0].row_number, 5)

    def test_malformed_row_column_count_mismatch(self) -> None:
        p = self._write_csv("jagged.csv", "id,name\n1,Alice\n2,Bob,Extra\n3,Carol\n")
        rep = audit_csv(p, primary_key=["id"])
        self.assertFalse(rep.passed)
        self.assertEqual(rep.total_rows, 3)
        self.assertEqual(rep.malformed_rows, 1)

    def test_blank_lines_ignored(self) -> None:
        p = self._write_csv("blanks.csv", "id,name\n1,Alice\n   \n,\n2,Bob\n")
        rep = audit_csv(p)
        self.assertEqual(rep.total_rows, 2)

    def test_empty_file_with_required_columns(self) -> None:
        p = self._write_csv("empty.csv", "")
        rep = audit_csv(p, required_columns=["id", "name"])
        self.assertFalse(rep.passed)
        self.assertEqual(rep.missing_columns, ["id", "name"])

    def test_header_only_csv(self) -> None:
        p = self._write_csv("header_only.csv", "id,name\n")
        rep = audit_csv(p, required_columns=["id"])
        self.assertTrue(rep.passed)
        self.assertEqual(rep.total_rows, 0)
        self.assertEqual(rep.quality_score, 100.0)

    def test_custom_semicolon_delimiter(self) -> None:
        p = self._write_csv("semi.csv", "id;city\n1;Tokyo\n2;Berlin\n")
        rep = audit_csv(p, required_columns=["id", "city"], primary_key=["id"], delimiter=";")
        self.assertTrue(rep.passed)
        self.assertEqual(rep.total_rows, 2)

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            audit_csv(self.root / "missing.csv")

    def test_empty_pk_cells_do_not_false_positive_duplicate(self) -> None:
        p = self._write_csv("empty_pk.csv", "id,name\n,Alice\n,Bob\n")
        rep = audit_csv(p, primary_key=["id"])
        self.assertEqual(rep.duplicate_count, 0)
        self.assertEqual(rep.missing_value_counts["id"], 2)

    def test_render_text_contains_sections(self) -> None:
        p = self._write_csv("t.csv", "id,email\n1,a@example.com\n1,\n")
        rep = audit_csv(p, primary_key=["id"])
        txt = render_text(rep)
        self.assertIn("CSVGuard Mini", txt)
        self.assertIn("Status        : FAIL", txt)
        self.assertIn("Missing Value Summary:", txt)
        self.assertIn("Duplicate Primary Keys", txt)

    def test_render_json_valid_structure(self) -> None:
        p = self._write_csv("j.csv", "id,email\n1,a@example.com\n")
        rep = audit_csv(p, primary_key=["id"])
        data = json.loads(render_json(rep))
        self.assertTrue(data["passed"])
        self.assertEqual(data["product"], "CSVGuard Mini")
        self.assertEqual(data["total_rows"], 1)

    def test_render_markdown_tables(self) -> None:
        p = self._write_csv("m.csv", "id,email\n1,a@example.com\n1,\n")
        rep = audit_csv(p, primary_key=["id"])
        md = render_markdown(rep)
        self.assertIn("# CSVGuard Mini Audit Report (FAIL)", md)
        self.assertIn("## Missing Values by Column", md)
        self.assertIn("## Duplicate Keys (`id`)", md)

    def test_cli_text_pass(self) -> None:
        p = self._write_csv("cli_ok.csv", "id,name\n1,Alice\n2,Bob\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([str(p), "--require-columns", "id,name", "--primary-key", "id", "--strict"])
        self.assertEqual(rc, 0)
        self.assertIn("Status        : PASS", buf.getvalue())

    def test_cli_strict_fail_returns_2(self) -> None:
        p = self._write_csv("cli_bad.csv", "id,name\n1,Alice\n1,Dup\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([str(p), "--primary-key", "id", "--strict"])
        self.assertEqual(rc, 2)

    def test_cli_json_format(self) -> None:
        p = self._write_csv("cli_json.csv", "id,name\n1,Alice\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([str(p), "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["total_rows"], 1)

    def test_cli_markdown_format(self) -> None:
        p = self._write_csv("cli_md.csv", "id,name\n1,Alice\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([str(p), "--format", "markdown"])
        self.assertEqual(rc, 0)
        self.assertIn("# CSVGuard Mini Audit Report (PASS)", buf.getvalue())

    def test_cli_missing_file_returns_1(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = main([str(self.root / "absent.csv")])
        self.assertEqual(rc, 1)
        self.assertIn("ERROR:", err.getvalue())

    def test_max_duplicates_cap(self) -> None:
        rows = ["id,v\n"] + [f"DUP,{i}\n" for i in range(10)]
        p = self._write_csv("many_dups.csv", "".join(rows))
        rep = audit_csv(p, primary_key=["id"], max_duplicates=3)
        self.assertEqual(rep.duplicate_count, 9)
        self.assertEqual(len(rep.duplicates), 3)


if __name__ == "__main__":
    unittest.main()
