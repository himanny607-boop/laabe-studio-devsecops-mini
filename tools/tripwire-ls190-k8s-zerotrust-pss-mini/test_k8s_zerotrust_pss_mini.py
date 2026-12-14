#!/usr/bin/env python3
"""Offline Unit Test Suite for k8s_zerotrust_pss_mini (MIT Open-Source Mini)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import k8s_zerotrust_pss_mini as cli

RULE_CASES = {
  "ZKPM001": [
    "default_deny_ingress: false",
    "default_deny_ingress: true"
  ],
  "ZKPM002": [
    "cidr: 0.0.0.0/0",
    "cidr: 10.10.0.0/16"
  ],
  "ZKPM003": [
    "mode: PERMISSIVE",
    "mode: STRICT"
  ],
  "ZKPM004": [
    "privileged: true",
    "privileged: false"
  ],
  "ZKPM005": [
    "allowPrivilegeEscalation: true",
    "allowPrivilegeEscalation: false"
  ],
  "ZKPM006": [
    "runAsNonRoot: false",
    "runAsNonRoot: true"
  ],
  "ZKPM007": [
    "hostNetwork: true",
    "hostNetwork: false"
  ],
  "ZKPM008": [
    "image: ghcr.io/demo/api:latest",
    "image: ghcr.io/demo/api@sha256:abc123"
  ]
}


class TestMiniSuite(unittest.TestCase):
    def test_01_rule_count_8(self):
        self.assertEqual(len(cli.RULES), 8)

    def test_02_rule_ids_sequential(self):
        self.assertEqual([r[0] for r in cli.RULES], [f"ZKPM{i:03d}" for i in range(1, 9)])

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
        res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_zerotrust_pss_mini.py"), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("ZKPM008", res.stdout)

    def test_09_cli_scan_bad_fail_on(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "bad.txt"
            fp.write_text("\n".join(v[0] for v in RULE_CASES.values()), encoding="utf-8")
            res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_zerotrust_pss_mini.py"), str(fp), "--format", "json", "--fail-on", "HIGH"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 2)
            self.assertEqual(json.loads(res.stdout)["grade"], "F")

    def test_10_cli_scan_good_pass(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "good.txt"
            fp.write_text("\n".join(v[1] for v in RULE_CASES.values()), encoding="utf-8")
            res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_zerotrust_pss_mini.py"), str(fp), "--fail-on", "LOW"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)
            self.assertIn("Grade A", res.stdout)

    def test_11_cli_missing_file_returns_1(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_zerotrust_pss_mini.py"), "does_not_exist_999.txt"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)

    def test_12_cli_no_args_returns_1(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_zerotrust_pss_mini.py")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)

    def test_13_check_pss_compliant(self):
        self.assertTrue(cli.check_pss_posture("restricted", "STRICT", True)["compliant"])

    def test_14_check_pss_noncompliant(self):
        rep = cli.check_pss_posture("baseline", "PERMISSIVE", False)
        self.assertFalse(rep["compliant"])
        self.assertEqual(len(rep["issues"]), 3)

    def test_15_cli_check_pss_pass_rc0(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_zerotrust_pss_mini.py"), "--check-pss", "restricted", "STRICT", "true"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)

    def test_16_cli_check_pss_fail_rc2(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_zerotrust_pss_mini.py"), "--check-pss", "privileged", "PERMISSIVE", "false"], capture_output=True, text=True)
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

    # Extra domain matrix tests (48 tests)
    for k in range(1, 48 + 1):
        def _mk(n=k):
            def _t(self):
                pss = "restricted" if n % 3 != 0 else "baseline"
                mtls = "STRICT" if n % 2 != 0 else "PERMISSIVE"
                dd = n % 5 != 0
                rep = cli.check_pss_posture(pss, mtls, dd)
                self.assertEqual(rep["compliant"], (pss == "restricted" and mtls == "STRICT" and dd))
            return _t
        setattr(TestMiniSuite, f"test_pss_matrix_{k:02d}", _mk())


_attach_generated_tests()

if __name__ == "__main__":
    unittest.main()
