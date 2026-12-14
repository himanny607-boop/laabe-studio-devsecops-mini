#!/usr/bin/env python3
"""Unit tests for tripwire-ls289-ci-runner-cache-cost-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import ci_runner_cache_mini as cli

VULN = {'pr_concurrency_cancel_on': False, 'docker_remote_cache_max_on': False, 'max_job_timeout_minutes': 90.0, 'paths_filter_enabled': False, 'macos_runner_guarded': False, 'spot_autoscaling_runners_on': False, 'arm64_runners_enabled': False, 'draft_pr_matrix_trimmed': False}
HARD = {'pr_concurrency_cancel_on': True, 'docker_remote_cache_max_on': True, 'max_job_timeout_minutes': 14.0, 'paths_filter_enabled': True, 'macos_runner_guarded': True, 'spot_autoscaling_runners_on': True, 'arm64_runners_enabled': True, 'draft_pr_matrix_trimmed': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"CIRNM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'ci_runner_cache_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'ci_runner_cache_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-ci-runner', 'GHA_CONCURRENCY_CANCEL_PR', '180000', '2400', '72.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"CIRNM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('GHA_CONCURRENCY_CANCEL_PR', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
