#!/usr/bin/env python3
"""Unit tests for Product95 MIT Mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import cro_swipe_lift_mini as cli

VULN = {
    "above_fold_5s_clarity": False,
    "three_tier_pricing_anchored": False,
    "checkout_fields_max": 9,
    "post_purchase_upsell_present": False,
    "risk_reversal_near_cta": False,
    "mobile_lcp_seconds_max": 5.2,
    "annual_discount_pct": 5.0,
    "cro_ledger_sha256_sealed": False,
}
HARD = {
    "above_fold_5s_clarity": True,
    "three_tier_pricing_anchored": True,
    "checkout_fields_max": 3,
    "post_purchase_upsell_present": True,
    "risk_reversal_near_cta": True,
    "mobile_lcp_seconds_max": 1.4,
    "annual_discount_pct": 20.0,
    "cro_ledger_sha256_sealed": True,
}


class TestCroSwipeLiftMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"CROMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cro_lift(self) -> None:
        r = cli.estimate_cro(12000, 2.5, 28.0, 29.0, 20.0)
        self.assertGreater(r["annual_revenue_lift_usd"], 50000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "cro_swipe_lift_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "cro_swipe_lift_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-cro", "15000", "2.8", "25", "29"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_revenue_lift_usd"], 50000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"CROMM{i:03d}"
        setattr(TestCroSwipeLiftMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestCroSwipeLiftMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        vis = 5000 + k * 1000
        setattr(TestCroSwipeLiftMini, f"test_lift_{k:02d}", lambda self, v=vis: self.assertGreater(cli.estimate_cro(v, 2.5, 25.0, 29.0)["annual_revenue_lift_usd"], 0))
        setattr(TestCroSwipeLiftMini, f"test_sha_{k:02d}", lambda self, v=vis: self.assertEqual(len(cli.estimate_cro(v, 2.5, 25.0, 29.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
