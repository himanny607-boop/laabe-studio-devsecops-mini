#!/usr/bin/env python3
"""Offline Unit Test Suite for sql_window_cte_mini (MIT Open-Source Mini)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import sql_window_cte_mini as cli

RULE_CASES = {
  "SQLM001": [
    "SELECT * FROM orders;",
    "SELECT order_id, total FROM orders;"
  ],
  "SQLM002": [
    "SELECT id FROM ev ORDER BY id LIMIT 20 OFFSET 2000;",
    "SELECT id FROM ev WHERE id > 2000 ORDER BY id LIMIT 20;"
  ],
  "SQLM003": [
    "SELECT id FROM a WHERE id NOT IN (SELECT id FROM b);",
    "SELECT a.id FROM a LEFT JOIN b ON a.id = b.id WHERE b.id IS NULL;"
  ],
  "SQLM004": [
    "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r) SELECT n FROM r;",
    "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r WHERE n < 20) SELECT n FROM r;"
  ],
  "SQLM005": [
    "SELECT LAST_VALUE(v) OVER (PARTITION BY k ORDER BY t) FROM x;",
    "SELECT LAST_VALUE(v) OVER (PARTITION BY k ORDER BY t ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) FROM x;"
  ],
  "SQLM006": [
    "SELECT id FROM u WHERE email LIKE '%corp.io';",
    "SELECT id FROM u WHERE email LIKE 'ops%';"
  ],
  "SQLM007": [
    "SELECT id FROM a UNION SELECT id FROM b;",
    "SELECT id FROM a UNION ALL SELECT id FROM b;"
  ],
  "SQLM008": [
    "CREATE INDEX idx_ord ON orders(uid);",
    "CREATE INDEX CONCURRENTLY idx_ord ON orders(uid);"
  ]
}


class TestMiniSuite(unittest.TestCase):
    def test_01_rule_count_8(self):
        self.assertEqual(len(cli.RULES), 8)

    def test_02_rule_ids_sequential(self):
        self.assertEqual([r[0] for r in cli.RULES], [f"SQLM{i:03d}" for i in range(1, 9)])

    def test_03_all_bad_combined_triggers_all_8(self):
        doc = "\n".join(v[0] for v in RULE_CASES.values())
        hits = cli.scan_text(doc, "all_bad.txt")
        self.assertEqual(len({h.rule_id for h in hits}), 8)
        self.assertEqual(cli.compute_score(hits), (0, "F"))

    def test_04_all_good_combined_zero_findings(self):
        doc = "\n".join(v[1] for v in RULE_CASES.values())
        hits = cli.scan_text(doc, "all_good.txt")
        self.assertEqual(hits, [])
        self.assertEqual(cli.compute_score(hits), (100, "A"))

    def test_05_comments_ignored(self):
        doc = "\n".join("# " + v[0] for v in RULE_CASES.values())
        self.assertEqual(cli.scan_text(doc, "comments.txt"), [])

    def test_06_slash_comments_ignored(self):
        doc = "\n".join("// " + v[0] for v in RULE_CASES.values())
        self.assertEqual(cli.scan_text(doc, "slash.txt"), [])

    def test_07_dash_comments_ignored(self):
        doc = "\n".join("-- " + v[0] for v in RULE_CASES.values())
        self.assertEqual(cli.scan_text(doc, "dash.txt"), [])

    def test_08_cli_list_rules_subprocess(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "sql_window_cte_mini.py"), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("SQLM008", res.stdout)

    def test_09_cli_scan_bad_fail_on(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "bad.txt"
            fp.write_text("\n".join(v[0] for v in RULE_CASES.values()), encoding="utf-8")
            res = subprocess.run([sys.executable, "-B", str(HERE / "sql_window_cte_mini.py"), str(fp), "--format", "json", "--fail-on", "HIGH"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 2)
            self.assertEqual(json.loads(res.stdout)["grade"], "F")

    def test_10_cli_scan_good_pass(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "good.txt"
            fp.write_text("\n".join(v[1] for v in RULE_CASES.values()), encoding="utf-8")
            res = subprocess.run([sys.executable, "-B", str(HERE / "sql_window_cte_mini.py"), str(fp), "--fail-on", "LOW"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)
            self.assertIn("Grade A", res.stdout)

    def test_11_cli_missing_file_returns_1(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "sql_window_cte_mini.py"), "does_not_exist_999.txt"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)

    def test_12_cli_no_args_returns_1(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "sql_window_cte_mini.py")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)

    def test_13_check_window_sum_10(self):
        rep = cli.check_window_sum(10)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["window_running_total"], 55)

    def test_14_check_window_sum_100(self):
        rep = cli.check_window_sum(100)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["window_running_total"], 5050)

    def test_15_cli_check_window_rc0(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "sql_window_cte_mini.py"), "--check-window", "20"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout)["window_running_total"], 210)

    def test_16_cli_json_format_clean(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "ok.sql"
            fp.write_text("SELECT order_id FROM orders;\n", encoding="utf-8")
            res = subprocess.run([sys.executable, "-B", str(HERE / "sql_window_cte_mini.py"), str(fp), "--format", "json"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)
            self.assertEqual(json.loads(res.stdout)["score"], 100)


def _attach_generated_tests():
    # 8 rules x 12 checks = 96 tests
    for idx, (rid, (bad, good)) in enumerate(RULE_CASES.items(), start=1):
        for variant_idx, fn in enumerate([
            lambda s, r=rid, b=bad: s.assertIn(r, [h.rule_id for h in cli.scan_text(b)]),
            lambda s, r=rid, g=good: s.assertNotIn(r, [h.rule_id for h in cli.scan_text(g)]),
            lambda s, r=rid, b=bad: s.assertEqual(cli.scan_text("# " + b), []),
            lambda s, r=rid, b=bad: s.assertEqual(cli.scan_text("// " + b), []),
            lambda s, r=rid, b=bad: s.assertEqual(cli.scan_text("-- " + b), []),
            lambda s, r=rid, b=bad: s.assertIn(r, [h.rule_id for h in cli.scan_text("   " + b)]),
            lambda s, r=rid, b=bad: s.assertIn(r, [h.rule_id for h in cli.scan_text(b + "   ")]),
            lambda s, r=rid, b=bad: s.assertIn(r, [h.rule_id for h in cli.scan_text(b.lower())]),
            lambda s, r=rid, b=bad: s.assertIn(r, [h.rule_id for h in cli.scan_text(b.upper())]),
            lambda s, r=rid, b=bad: s.assertTrue(any(h.line == 2 for h in cli.scan_text("\n" + b) if h.rule_id == r)),
            lambda s, r=rid, b=bad: s.assertTrue(any(h.line == 3 for h in cli.scan_text("# a\n# b\n" + b) if h.rule_id == r)),
            lambda s, r=rid, b=bad: s.assertLess(cli.compute_score(cli.scan_text(b))[0], 100),
        ], start=1):
            setattr(TestMiniSuite, f"test_rule_{idx:02d}_v{variant_idx:02d}_{rid}", fn)

    # Extra domain matrix tests (44 tests)
    for k in range(1, 44 + 1):
        def _mk(n=k):
            def _t(self):
                rep = cli.check_window_sum(n)
                self.assertTrue(rep["ok"])
                self.assertEqual(rep["window_running_total"], n * (n + 1) // 2)
            return _t
        setattr(TestMiniSuite, f"test_window_sum_matrix_{k:02d}", _mk())


_attach_generated_tests()

if __name__ == "__main__":
    unittest.main()
