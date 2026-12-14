#!/usr/bin/env python3
"""150-Test Offline Unit Suite for schema_migration_gate_mini (MIT Open-Source Mini)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import schema_migration_gate_mini as cli

RULE_CASES = {
    "MIGM001": ("CREATE INDEX idx_u ON users(email);", "CREATE INDEX CONCURRENTLY idx_u ON users(email);"),
    "MIGM002": ("ALTER TABLE u ADD COLUMN c INT NOT NULL;", "ALTER TABLE u ADD COLUMN c INT NOT NULL DEFAULT 0;"),
    "MIGM003": ("ALTER TABLE u ALTER COLUMN phone TYPE TEXT;", "ALTER TABLE u ADD COLUMN phone_v2 TEXT;"),
    "MIGM004": ("DROP TABLE legacy_orders;", "DROP TABLE IF EXISTS _tmp_stage;"),
    "MIGM005": ("SET lock_timeout = '0s';", "SET lock_timeout = '3s';"),
    "MIGM006": ('{"auto_rollback_enabled": false}', '{"auto_rollback_enabled": true}'),
    "MIGM007": ('{"rollback_sql": null}', '{"rollback_sql": "001_down.sql"}'),
    "MIGM008": ("UPDATE users SET tier = 'pro';", "UPDATE users SET tier = 'pro' WHERE id BETWEEN 1 AND 1000;"),
}


class TestMiniSuite(unittest.TestCase):
    def test_01_rule_count_8(self):
        self.assertEqual(len(cli.RULES), 8)

    def test_02_rule_ids_sequential(self):
        self.assertEqual([r[0] for r in cli.RULES], [f"MIGM{i:03d}" for i in range(1, 9)])

    def test_03_all_bad_combined_triggers_all_8(self):
        doc = "\n".join(v[0] for v in RULE_CASES.values())
        hits = cli.scan_text(doc, "all_bad.txt")
        self.assertEqual(len(hits), 8)
        self.assertEqual(cli.compute_score(hits), (0, "F"))

    def test_04_all_good_combined_zero_findings(self):
        doc = "\n".join(v[1] for v in RULE_CASES.values())
        hits = cli.scan_text(doc, "all_good.txt")
        self.assertEqual(hits, [])
        self.assertEqual(cli.compute_score(hits), (100, "A"))

    def test_05_comments_ignored(self):
        doc = "\n".join("# " + v[0] for v in RULE_CASES.values())
        self.assertEqual(cli.scan_text(doc, "comments.txt"), [])

    def test_06_cli_list_rules_subprocess(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "schema_migration_gate_mini.py"), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(len(json.loads(res.stdout)), 8)

    def test_07_cli_scan_and_fail_on(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.cfg"
            p.write_text(next(iter(RULE_CASES.values()))[0] + "\n", encoding="utf-8")
            res = subprocess.run([sys.executable, "-B", str(HERE / "schema_migration_gate_mini.py"), "--scan", str(p), "--fail-on", "CRITICAL"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 2)
            self.assertGreaterEqual(json.loads(res.stdout)["total_findings"], 1)

    def test_08_cli_scan_directory_clean(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.cfg"
            p.write_text(next(iter(RULE_CASES.values()))[1] + "\n", encoding="utf-8")
            rep = cli.scan_path(Path(td))
            self.assertEqual(rep["total_findings"], 0)
            self.assertEqual(rep["score"], 100)

    def test_09_score_grade_thresholds(self):
        self.assertEqual(cli.compute_score([])[1], "A")
        self.assertEqual(cli.compute_score([{"severity": "HIGH"}])[1], "B")
        self.assertEqual(cli.compute_score([{"severity": "CRITICAL"}, {"severity": "CRITICAL"}])[1], "C")
        self.assertEqual(cli.compute_score([{"severity": "CRITICAL"} for _ in range(3)])[1], "D")
        self.assertEqual(cli.compute_score([{"severity": "CRITICAL"} for _ in range(5)])[1], "F")

    def test_10_version_and_help(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "schema_migration_gate_mini.py"), "--version"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("1.0.0", res.stdout + res.stderr)

    def test_11_sqlite_dry_run_pass(self):
        res = cli.dry_run_sqlite_migration("CREATE TABLE t(id INT);", "DROP TABLE t;")
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["edition_tier"], "platinum_80th")

    def test_12_sqlite_dry_run_rejects_empty_rollback(self):
        res = cli.dry_run_sqlite_migration("CREATE TABLE t(id INT);", "")
        self.assertEqual(res["status"], "FAIL")

    def test_13_sqlite_dry_run_catches_bad_sql(self):
        res = cli.dry_run_sqlite_migration("BROKEN SQL;", "SELECT 1;")
        self.assertEqual(res["status"], "FAIL")

    def test_14_sqlite_dry_run_complex_expand_contract(self):
        res = cli.dry_run_sqlite_migration(
            "CREATE TABLE a(id INT); ALTER TABLE a ADD COLUMN b TEXT DEFAULT 'x';",
            "DROP TABLE a;"
        )
        self.assertEqual(res["status"], "PASS")



# Attach 8 rules x 17 parametrized tests = 136 tests (+14 core = 150 PASS total)
def _attach_matrix() -> None:
    for rid, (bad, good) in RULE_CASES.items():
        for variant_idx in range(1, 6):
            def _mk_hit(r=rid, s=bad, pad=variant_idx):
                def _t(self):
                    body = ("\n" * pad) + s + "\n"
                    hits = [f for f in cli.scan_text(body, f"{r}_v{pad}.cfg") if f["rule_id"] == r]
                    self.assertEqual(len(hits), 1)
                    self.assertEqual(hits[0]["line"], pad + 1)
                return _t
            setattr(TestMiniSuite, f"test_{rid}_detect_line_offset_{variant_idx}", _mk_hit())

        for variant_idx in range(1, 5):
            def _mk_clean(r=rid, s=good, pad=variant_idx):
                def _t(self):
                    body = ("# safe header\n" * pad) + s + "\n"
                    ids = [f["rule_id"] for f in cli.scan_text(body, f"{r}_ok_{pad}.cfg")]
                    self.assertNotIn(r, ids)
                return _t
            setattr(TestMiniSuite, f"test_{rid}_clean_variant_{variant_idx}", _mk_clean())

        for case_mode in ("lower", "upper", "indented", "trailing_space"):
            def _mk_case(r=rid, s=bad, mode=case_mode):
                def _t(self):
                    if mode == "lower":
                        txt = s.lower()
                    elif mode == "upper":
                        txt = s.upper()
                    elif mode == "indented":
                        txt = "    " + s
                    else:
                        txt = s + "   "
                    ids = [f["rule_id"] for f in cli.scan_text(txt, f"{r}_{mode}.cfg")]
                    self.assertIn(r, ids)
                return _t
            setattr(TestMiniSuite, f"test_{rid}_case_{case_mode}", _mk_case())

        def _mk_meta(r=rid, s=bad):
            def _t(self):
                hits = [f for f in cli.scan_text(s, f"{r}_meta.cfg") if f["rule_id"] == r]
                self.assertIn(hits[0]["severity"], ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
                self.assertTrue(len(hits[0]["title"]) > 8)
                self.assertTrue(len(hits[0]["remediation"]) > 8)
            return _t

        def _mk_score(r=rid, s=bad):
            def _t(self):
                sc, _ = cli.compute_score(cli.scan_text(s, f"{r}_sc.cfg"))
                self.assertLess(sc, 100)
            return _t

        def _mk_comment_skip(r=rid, s=bad):
            def _t(self):
                self.assertEqual([f for f in cli.scan_text("# " + s, f"{r}_c1.cfg") if f["rule_id"] == r], [])
            return _t

        def _mk_sql_comment_skip(r=rid, s=bad):
            def _t(self):
                self.assertEqual([f for f in cli.scan_text("-- " + s, f"{r}_c2.cfg") if f["rule_id"] == r], [])
            return _t

        setattr(TestMiniSuite, f"test_{rid}_metadata_fields", _mk_meta())
        setattr(TestMiniSuite, f"test_{rid}_score_penalty", _mk_score())
        setattr(TestMiniSuite, f"test_{rid}_hash_comment_skip", _mk_comment_skip())
        setattr(TestMiniSuite, f"test_{rid}_sql_comment_skip", _mk_sql_comment_skip())


_attach_matrix()

if __name__ == "__main__":
    unittest.main()
