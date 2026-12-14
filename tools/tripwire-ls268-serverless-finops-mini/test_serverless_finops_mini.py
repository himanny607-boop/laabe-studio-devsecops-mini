#!/usr/bin/env python3
"""Unit tests for tripwire-ls268-serverless-finops-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import serverless_finops_mini as cli

VULN = {'arm64_graviton_enabled': False, 'memory_power_tuned_ratio': 0.34, 'cold_start_mitigation_enabled': False, 'vpc_nat_egress_eliminated': False, 'max_concurrency_capped': False, 'artifact_size_mb_max': 200, 'sync_timeout_seconds_max': 120, 'recursive_loop_protection_on': False}
HARD = {'arm64_graviton_enabled': True, 'memory_power_tuned_ratio': 0.98, 'cold_start_mitigation_enabled': True, 'vpc_nat_egress_eliminated': True, 'max_concurrency_capped': True, 'artifact_size_mb_max': 25, 'sync_timeout_seconds_max': 15, 'recursive_loop_protection_on': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SVLSM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'serverless_finops_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'serverless_finops_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-serverless', 'AWS_LAMBDA_ARM64_POWER_TUNE', "10000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SVLSM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('AWS_LAMBDA_ARM64_POWER_TUNE', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
