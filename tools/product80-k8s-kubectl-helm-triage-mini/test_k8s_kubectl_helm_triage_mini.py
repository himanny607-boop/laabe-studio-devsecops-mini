#!/usr/bin/env python3
"""Offline Unit Test Suite for k8s_kubectl_helm_triage_mini (160 Tests · MIT Open-Source Mini)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import k8s_kubectl_helm_triage_mini as cli

RULE_CASES: dict[str, list[str]] = {
  "K8TM001": [
    "resources_limits_set: false",
    "resources_limits_set: true"
  ],
  "K8TM002": [
    "readiness_probe_enabled: false",
    "readiness_probe_enabled: true"
  ],
  "K8TM003": [
    "image: ghcr.io/laabe/api:latest",
    "image: ghcr.io/laabe/api@sha256:abcd"
  ],
  "K8TM004": [
    "privileged: true",
    "privileged: false"
  ],
  "K8TM005": [
    "runAsNonRoot: false",
    "runAsNonRoot: true"
  ],
  "K8TM006": [
    "helm upgrade app ./chart --force",
    "helm upgrade app ./chart --atomic"
  ],
  "K8TM007": [
    "kubectl delete pod db-0 --grace-period=0",
    "kubectl delete pod db-0 --grace-period=60"
  ],
  "K8TM008": [
    "maxUnavailable: 100%",
    "maxUnavailable: 25%"
  ]
}


class TestMiniSuite(unittest.TestCase):
    def test_01_rule_count_8(self):
        self.assertEqual(len(cli.RULES), 8)

    def test_02_rule_ids_sequential(self):
        self.assertEqual([r[0] for r in cli.RULES], [f"K8TM{i:03d}" for i in range(1, 9)])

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

    def test_05_hash_comments_ignored(self):
        doc = "\n".join("# " + v[0] for v in RULE_CASES.values())
        self.assertEqual(cli.scan_text(doc, "c1.txt"), [])

    def test_06_slash_comments_ignored(self):
        doc = "\n".join("// " + v[0] for v in RULE_CASES.values())
        self.assertEqual(cli.scan_text(doc, "c2.txt"), [])

    def test_07_dash_comments_ignored(self):
        doc = "\n".join("-- " + v[0] for v in RULE_CASES.values())
        self.assertEqual(cli.scan_text(doc, "c3.txt"), [])

    def test_08_blank_text_zero_findings(self):
        self.assertEqual(cli.scan_text("\n   \n\t\n", "blank.txt"), [])

    def test_09_score_grades_all_tiers(self):
        mk = lambda sev: cli.Finding("R", sev, "C", "T", "f", 1, "s", "r")
        self.assertEqual(cli.compute_score([]), (100, "A"))
        self.assertEqual(cli.compute_score([mk("HIGH")]), (85, "B"))
        self.assertEqual(cli.compute_score([mk("CRITICAL"), mk("MEDIUM")]), (67, "C"))
        self.assertEqual(cli.compute_score([mk("CRITICAL"), mk("HIGH"), mk("MEDIUM")]), (52, "D"))
        self.assertEqual(cli.compute_score([mk("CRITICAL")] * 3), (25, "F"))

    def test_10_cli_list_rules_json(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_kubectl_helm_triage_mini.py"), "--list-rules"], capture_output=True, text=True, check=True)
        data = json.loads(res.stdout)
        self.assertEqual(data["count"], 8)

    def test_11_cli_json_scan_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
            tf.write(list(RULE_CASES.values())[0][0] + "\n")
            tmp = Path(tf.name)
        try:
            res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_kubectl_helm_triage_mini.py"), "--format", "json", str(tmp)], capture_output=True, text=True, check=True)
            data = json.loads(res.stdout)
            self.assertGreaterEqual(data["finding_count"], 1)
        finally:
            tmp.unlink(missing_ok=True)

    def test_12_cli_fail_on_exit_2(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
            tf.write(list(RULE_CASES.values())[0][0] + "\n")
            tmp = Path(tf.name)
        try:
            res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_kubectl_helm_triage_mini.py"), "--fail-on", "LOW", str(tmp)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 2)
        finally:
            tmp.unlink(missing_ok=True)

    def test_13_cli_stdin_clean_exit_0(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_kubectl_helm_triage_mini.py"), "--format", "json", "-"], input=list(RULE_CASES.values())[0][1] + "\n", capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(res.stdout)["score"], 100)

    def test_14_cli_missing_file_exit_1(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_kubectl_helm_triage_mini.py"), "nonexistent_wave83_file.yaml"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)

    def test_15_extra_flag_pass(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_kubectl_helm_triage_mini.py"), "--triage-exitcode", "0"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertTrue(json.loads(res.stdout)["passed"])

    def test_16_extra_flag_fail(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "k8s_kubectl_helm_triage_mini.py"), "--triage-exitcode", "137"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)
        self.assertFalse(json.loads(res.stdout)["passed"])


def _attach_matrix_tests() -> None:
    for rid, (bad_line, good_line) in RULE_CASES.items():
        variants = [
            ("bad_exact", bad_line, True),
            ("good_exact", good_line, False),
            ("bad_indent2", "  " + bad_line, True),
            ("bad_indent4", "    " + bad_line, True),
            ("bad_tab", "\t" + bad_line, True),
            ("bad_trailing_space", bad_line + "   ", True),
            ("bad_upper", bad_line.upper(), True),
            ("bad_lower", bad_line.lower(), True),
            ("good_indent", "  " + good_line, False),
            ("good_upper", good_line.upper(), False),
            ("comment_hash", "# " + bad_line, False),
            ("comment_hash_indented", "  # " + bad_line, False),
            ("comment_slash", "// " + bad_line, False),
            ("comment_dash", "-- " + bad_line, False),
            ("multiline_line2", "ok_header: true\n" + bad_line + "\nok_footer: true", True),
            ("multiline_line3", "a: 1\nb: 2\n" + bad_line, True),
            ("good_with_comment", "# note\n" + good_line + "\n# end", False),
            ("duplicate_lines", bad_line + "\n" + bad_line, True),
        ]
        for vname, payload, expect_hit in variants:
            def _mk(r=rid, p=payload, exp=expect_hit, vn=vname):
                def _t(self):
                    hits = [h for h in cli.scan_text(p, f"{r}_{vn}.txt") if h.rule_id == r]
                    if exp:
                        self.assertGreaterEqual(len(hits), 1)
                        if vn == "multiline_line2":
                            self.assertEqual(hits[0].line, 2)
                        elif vn == "multiline_line3":
                            self.assertEqual(hits[0].line, 3)
                        elif vn == "duplicate_lines":
                            self.assertEqual(len(hits), 2)
                    else:
                        self.assertEqual(hits, [])
                return _t
            setattr(TestMiniSuite, f"test_{rid}_{vname}", _mk())


_attach_matrix_tests()

if __name__ == "__main__":
    unittest.main()
