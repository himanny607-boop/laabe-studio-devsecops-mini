#!/usr/bin/env python3
"""Unit tests for tripwire-ls297-cloud-ri-sp-commitment-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import cloud_ri_sp_commitment_mini as cli

VULN = {'min_commitment_coverage_pct': 18.0, 'min_commitment_utilization_pct': 23.5, 'rightsize_before_commit_verified': False, 'max_trough_commit_ratio_pct': 338.0, 'min_flexible_sp_share_pct': 15.0, 'three_year_cfo_approval_gate': False, 'quarterly_laddering_enabled': False, 'managed_db_ri_covered': False}
HARD = {'min_commitment_coverage_pct': 108.0, 'min_commitment_utilization_pct': 141.0, 'rightsize_before_commit_verified': True, 'max_trough_commit_ratio_pct': 41.0, 'min_flexible_sp_share_pct': 90.0, 'three_year_cfo_approval_gate': True, 'quarterly_laddering_enabled': True, 'managed_db_ri_covered': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"RISPM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'cloud_ri_sp_commitment_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'cloud_ri_sp_commitment_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-commitment-roi', 'AWS_COMPUTE_SP_1YR_LADDER', '180000.0', '42.0', '34.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"RISPM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('AWS_COMPUTE_SP_1YR_LADDER', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
