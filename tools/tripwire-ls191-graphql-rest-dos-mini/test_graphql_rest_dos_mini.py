#!/usr/bin/env python3
"""Offline Unit Test Suite for graphql_rest_dos_mini (MIT Open-Source Mini)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import graphql_rest_dos_mini as cli

RULE_CASES = {
  "GQLM001": [
    "\"max_query_depth\": 0",
    "\"max_query_depth\": 6"
  ],
  "GQLM002": [
    "\"max_query_complexity\": 0",
    "\"max_query_complexity\": 500"
  ],
  "GQLM003": [
    "\"introspection_enabled\": true",
    "\"introspection_enabled\": false"
  ],
  "GQLM004": [
    "\"max_aliases\": 0",
    "\"max_aliases\": 10"
  ],
  "GQLM005": [
    "\"block_breaking_changes\": false",
    "\"block_breaking_changes\": true"
  ],
  "GQLM006": [
    "\"cors_allow_origin\": \"*\"",
    "\"cors_allow_origin\": \"https://app.example.com\""
  ],
  "GQLM007": [
    "\"allow_unauthenticated_mutations\": true",
    "\"allow_unauthenticated_mutations\": false"
  ],
  "GQLM008": [
    "\"rate_limit_enabled\": false",
    "\"rate_limit_enabled\": true"
  ]
}


class TestMiniSuite(unittest.TestCase):
    def test_01_rule_count_8(self):
        self.assertEqual(len(cli.RULES), 8)

    def test_02_rule_ids_sequential(self):
        self.assertEqual([r[0] for r in cli.RULES], [f"GQLM{i:03d}" for i in range(1, 9)])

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
        res = subprocess.run([sys.executable, "-B", str(HERE / "graphql_rest_dos_mini.py"), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("GQLM008", res.stdout)

    def test_09_cli_scan_bad_fail_on(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "bad.txt"
            fp.write_text("\n".join(v[0] for v in RULE_CASES.values()), encoding="utf-8")
            res = subprocess.run([sys.executable, "-B", str(HERE / "graphql_rest_dos_mini.py"), str(fp), "--format", "json", "--fail-on", "HIGH"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 2)
            self.assertEqual(json.loads(res.stdout)["grade"], "F")

    def test_10_cli_scan_good_pass(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "good.txt"
            fp.write_text("\n".join(v[1] for v in RULE_CASES.values()), encoding="utf-8")
            res = subprocess.run([sys.executable, "-B", str(HERE / "graphql_rest_dos_mini.py"), str(fp), "--fail-on", "LOW"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)
            self.assertIn("Grade A", res.stdout)

    def test_11_cli_missing_file_returns_1(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "graphql_rest_dos_mini.py"), "does_not_exist_999.txt"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)

    def test_12_cli_no_args_returns_1(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "graphql_rest_dos_mini.py")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)

    def test_13_calc_depth_safe(self):
        self.assertTrue(cli.calc_query_depth("{ user { id name } }")["allowed"])

    def test_14_calc_depth_blocks_deep_and_introspection(self):
        self.assertFalse(cli.calc_query_depth("{ a { b { c { d { e { f { g { id } } } } } } } }")["allowed"])
        self.assertFalse(cli.calc_query_depth("{ __schema { types { name } } }")["allowed"])

    def test_15_cli_calc_depth_safe_rc0(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "graphql_rest_dos_mini.py"), "--calc-depth", "{ user { id } }"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)

    def test_16_cli_calc_depth_deep_rc2(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "graphql_rest_dos_mini.py"), "--calc-depth", "{a{b{c{d{e{f{g{h}}}}}}}}"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)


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
                d = (n % 10) + 1
                q = "{ " * d + "id" + " }" * d
                rep = cli.calc_query_depth(q, max_depth=6)
                self.assertEqual(rep["depth"], d)
                self.assertEqual(rep["allowed"], d <= 6)
            return _t
        setattr(TestMiniSuite, f"test_depth_matrix_{k:02d}", _mk())


_attach_generated_tests()

if __name__ == "__main__":
    unittest.main()
