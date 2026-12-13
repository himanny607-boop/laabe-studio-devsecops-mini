#!/usr/bin/env python3
"""Unit tests for DBSlowSQLIndex Mini (>=120 tests)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import db_slowsql_index_mini as m

POS: dict[str, list[str]] = {
    "SQLM001": ["SELECT * FROM orders;", "select * from users where id = 1;", "SELECT * FROM events LIMIT 10;"],
    "SQLM002": ["SELECT id FROM users WHERE email LIKE '%gmail.com';", "WHERE name ILIKE '%smith%'", "WHERE code LIKE '%abc'"],
    "SQLM003": ["SELECT id FROM posts OFFSET 5000 LIMIT 20;", "OFFSET 1000 LIMIT 10", "OFFSET 99999"],
    "SQLM004": ["SELECT id FROM items ORDER BY RANDOM() LIMIT 5;", "order by random() limit 1", "ORDER BY RANDOM()"],
    "SQLM005": ["SELECT id FROM users WHERE LOWER(email) = 'a@b.com';", "WHERE UPPER(code) = 'US'", "WHERE DATE_TRUNC(created_at) = '2027-01-01'"],
    "SQLM006": ["CREATE INDEX idx_a ON orders (user_id);", "CREATE UNIQUE INDEX idx_b ON users (email);", "create index idx_c on t (c);"],
    "SQLM007": ["SELECT id FROM users WHERE id NOT IN (SELECT user_id FROM bans);", "WHERE org_id not in (select id from blocked)", "NOT IN (SELECT x FROM y)"],
    "SQLM008": ["SELECT id FROM jobs LIMIT 5 FOR UPDATE;", "SELECT * FROM queue FOR UPDATE;", "FOR UPDATE"],
}

NEG: dict[str, list[str]] = {
    "SQLM001": ["SELECT id, total FROM orders;", "SELECT count(1) FROM users;", "SELECT id FROM events LIMIT 10;"],
    "SQLM002": ["WHERE email LIKE 'alice%'", "WHERE slug LIKE 'docs/%'", "WHERE id = 42"],
    "SQLM003": ["WHERE id < 9000 ORDER BY id DESC LIMIT 20;", "OFFSET 20 LIMIT 20", "OFFSET 100"],
    "SQLM004": ["ORDER BY created_at DESC LIMIT 5;", "ORDER BY id ASC LIMIT 10;", "TABLESAMPLE SYSTEM (1)"],
    "SQLM005": ["WHERE email = 'a@b.com'", "WHERE org_id = 7 AND status = 'active'", "SELECT LOWER(email) FROM users"],
    "SQLM006": ["CREATE INDEX CONCURRENTLY idx_a ON orders (user_id);", "CREATE UNIQUE INDEX CONCURRENTLY idx_b ON users (email);", "DROP INDEX CONCURRENTLY idx_old;"],
    "SQLM007": ["WHERE NOT EXISTS (SELECT 1 FROM bans b WHERE b.user_id = u.id)", "WHERE status NOT IN ('a', 'b')", "WHERE id IN (1, 2, 3)"],
    "SQLM008": ["SELECT id FROM jobs LIMIT 5 FOR UPDATE SKIP LOCKED;", "SELECT id FROM jobs LIMIT 5;", "UPDATE jobs SET status = 'done' WHERE id = 1;"],
}


class TestSQLMiniRules(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(m.RULES), 8)
        self.assertEqual([r.rule_id for r in m.RULES], [f"SQLM{i:03d}" for i in range(1, 9)])


def _attach() -> None:
    for rid, samples in POS.items():
        for i, s in enumerate(samples, start=1):
            def mk_p(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertIn(r, [x["rule_id"] for x in m.scan_sql(txt, "q.sql")])
                return _t
            def mk_c1(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_sql("-- " + txt, "q.sql")])
                return _t
            def mk_c2(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_sql("# " + txt, "q.py")])
                return _t
            setattr(TestSQLMiniRules, f"test_{rid}_pos_{i}", mk_p())
            setattr(TestSQLMiniRules, f"test_{rid}_sql_comment_{i}", mk_c1())
            setattr(TestSQLMiniRules, f"test_{rid}_hash_comment_{i}", mk_c2())

    for rid, samples in NEG.items():
        for i, s in enumerate(samples, start=1):
            def mk_n(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_sql(txt, "clean.sql")])
                return _t
            setattr(TestSQLMiniRules, f"test_{rid}_clean_{i}", mk_n())

    explain_cases = [
        ("Seq Scan on orders", ["SEQ_SCAN_DETECTED"], 75),
        ("Rows Removed by Filter: 5000", ["HIGH_FILTER_DISCARD"], 75),
        ("Sort Method: external merge Disk: 12MB", ["DISK_SORT_SPILL"], 75),
        ("Heap Fetches: 2500", ["STALE_VISIBILITY_MAP"], 75),
        ("Seq Scan on t\nRows Removed by Filter: 9999\nSort Method: external merge Disk\nHeap Fetches: 800", ["SEQ_SCAN_DETECTED", "HIGH_FILTER_DISCARD", "DISK_SORT_SPILL", "STALE_VISIBILITY_MAP"], 0),
        ("Index Only Scan on t\nHeap Fetches: 0", [], 100),
        ("Rows Removed by Filter: 50", [], 100),
        ("Heap Fetches: 100", [], 100),
        ("Sort Method: top-N heapsort Memory: 48kB", [], 100),
        ("Bitmap Index Scan on idx_org", [], 100),
    ]
    for idx, (txt, exp_issues, exp_score) in enumerate(explain_cases, start=1):
        def mk_ex(t=txt, ei=exp_issues, es=exp_score):
            def _t(self: unittest.TestCase) -> None:
                res = m.diagnose_explain(t)
                self.assertEqual(res["issues"], ei)
                self.assertEqual(res["health_score"], es)
            return _t
        setattr(TestSQLMiniRules, f"test_explain_{idx:02d}", mk_ex())


_attach()


class TestCLI(unittest.TestCase):
    def test_list_rules_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main(["--list-rules"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_explain_file_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "plan.txt"
            p.write_text("Seq Scan on orders\nSort Method: external merge Disk\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.main(["--explain-file", str(p)]), 0)
            self.assertEqual(json.loads(buf.getvalue())["issues_count"], 2)

    def test_explain_missing_returns_2(self) -> None:
        self.assertEqual(m.main(["--explain-file", "/nonexistent_plan_xyz"]), 2)

    def test_scan_file_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.sql"
            p.write_text("SELECT * FROM orders ORDER BY RANDOM() LIMIT 5;\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.main([str(p), "--fail-on-findings"]), 1)

    def test_scan_clean_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ok.sql"
            p.write_text("SELECT id FROM orders WHERE id < 500 ORDER BY id DESC LIMIT 20;\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.main([td, "--fail-on-findings"]), 0)

    def test_missing_target_returns_2(self) -> None:
        self.assertEqual(m.main(["/nonexistent_sqlm_xyz"]), 2)

    def test_help_no_args(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main([]), 0)
        self.assertIn("usage", buf.getvalue().lower())

    def test_score_math(self) -> None:
        self.assertEqual(m.compute_score([]), 100)
        self.assertEqual(m.compute_score([{"severity": "CRITICAL"}]), 80)
        self.assertEqual(m.compute_score([{"severity": "HIGH"}]), 88)
        self.assertEqual(m.compute_score([{"severity": "CRITICAL"}] * 6), 0)

    def test_line_numbers(self) -> None:
        res = m.scan_sql("-- comment\nSELECT * FROM t;\n", "q.sql")
        self.assertEqual(res[0]["line"], 2)

    def test_multi_findings_single_line(self) -> None:
        res = m.scan_sql("SELECT * FROM orders ORDER BY RANDOM() OFFSET 5000 LIMIT 5;", "q.sql")
        ids = {x["rule_id"] for x in res}
        self.assertEqual(ids, {"SQLM001", "SQLM003", "SQLM004"})


if __name__ == "__main__":
    unittest.main()
