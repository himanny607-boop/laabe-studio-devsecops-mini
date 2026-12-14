#!/usr/bin/env python3
"""Unit tests for product103-b2b-roi-deal-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import b2b_roi_deal_mini as cli

VULN = {'quantified_headline_roi_present': False, 'cfo_payback_days_max': 406.0, 'three_part_narrative_enforced': False, 'named_exec_testimonial_verified': False, 'security_procurement_onepager': False, 'champion_forward_deck_ready': False, 'enterprise_win_rate_pct_min': 9.8, 'median_sales_cycle_days_max': 203.5}
HARD = {'quantified_headline_roi_present': True, 'cfo_payback_days_max': 40.5, 'three_part_narrative_enforced': True, 'named_exec_testimonial_verified': True, 'security_procurement_onepager': True, 'champion_forward_deck_ready': True, 'enterprise_win_rate_pct_min': 33.6, 'median_sales_cycle_days_max': 20.25}


class TestProduct103DealRoiMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"DEALM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_deal_roi(450000, 24.0, 28.0, 22.0)
        self.assertGreater(r["net_new_arr_lift_usd"], 25000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "b2b_roi_deal_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "b2b_roi_deal_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-deal", "450000", "24", "28", "22"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["net_new_arr_lift_usd"], 25000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"DEALM{i:03d}"
        setattr(TestProduct103DealRoiMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct103DealRoiMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        acv = 150000 + k * 10000
        setattr(TestProduct103DealRoiMini, f"test_deal_{k:02d}", lambda self, a=acv: self.assertGreater(cli.estimate_deal_roi(a, 22.0, 25.0, 18.0)["net_new_arr_lift_usd"], 5000.0))
        setattr(TestProduct103DealRoiMini, f"test_sha_{k:02d}", lambda self, a=acv: self.assertEqual(len(cli.estimate_deal_roi(a, 22.0, 25.0, 18.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
