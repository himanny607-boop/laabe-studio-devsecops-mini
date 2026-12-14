#!/usr/bin/env python3
"""Unit tests for product102-nrr-retention-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import nrr_retention_mini as cli

VULN = {
    "time_to_first_value_min_max": 90.0,
    "day1_activation_rate_pct_min": 12.0,
    "cohort_nrr_pct_min": 84.0,
    "cohort_grr_pct_min": 75.0,
    "day3_stalled_rescue_active": False,
    "cancel_pause_save_flow_active": False,
    "quota_80pct_upsell_nudge": False,
    "nrr_audit_sha256_sealed": False,
}
HARD = {
    "time_to_first_value_min_max": 6.0,
    "day1_activation_rate_pct_min": 56.0,
    "cohort_nrr_pct_min": 124.0,
    "cohort_grr_pct_min": 95.0,
    "day3_stalled_rescue_active": True,
    "cancel_pause_save_flow_active": True,
    "quota_80pct_upsell_nudge": True,
    "nrr_audit_sha256_sealed": True,
}


class TestProduct102NrrRetentionMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"NRRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_nrr(50000, 1.8, 3.4, 15)
        self.assertGreater(r["annual_nrr_pct"], 115.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "nrr_retention_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "nrr_retention_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-nrr", "50000", "1.8", "3.4", "15"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_nrr_pct"], 115.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"NRRM{i:03d}"
        setattr(TestProduct102NrrRetentionMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct102NrrRetentionMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        mrr = 10000 + k * 500
        setattr(TestProduct102NrrRetentionMini, f"test_nrr_{k:02d}", lambda self, m=mrr: self.assertGreater(cli.estimate_nrr(m, 1.5, 3.4, 15)["annual_nrr_pct"], 100.0))
        setattr(TestProduct102NrrRetentionMini, f"test_sha_{k:02d}", lambda self, m=mrr: self.assertEqual(len(cli.estimate_nrr(m, 1.5, 3.4, 15)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
