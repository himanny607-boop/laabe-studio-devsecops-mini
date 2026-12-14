#!/usr/bin/env python3
"""Unit tests for product100-solo-revenue-os-100th-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import solo_revenue_os_100th_mini as cli

VULN = {
    "three_tier_pricing_ladder_live": False,
    "net_gross_margin_pct_min": 42.0,
    "post_purchase_upsell_wired": False,
    "promo_code_margin_verified": False,
    "us_tax_reserve_pct_min": 5.0,
    "zero_dependency_offline_zip": False,
    "delivery_manifest_sha256_present": False,
    "refund_rate_pct_max": 12.0,
}
HARD = {
    "three_tier_pricing_ladder_live": True,
    "net_gross_margin_pct_min": 92.0,
    "post_purchase_upsell_wired": True,
    "promo_code_margin_verified": True,
    "us_tax_reserve_pct_min": 30.0,
    "zero_dependency_offline_zip": True,
    "delivery_manifest_sha256_present": True,
    "refund_rate_pct_max": 0.8,
}


class TestProduct100SoloRevenueOsMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SOLOM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_empire(35000, 3.5, 29.0, 26.0, 7.0)
        self.assertGreater(r["annual_net_profit_usd"], 150000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "solo_revenue_os_100th_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "solo_revenue_os_100th_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-empire", "35000", "3.5", "29", "26", "7"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_net_profit_usd"], 150000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SOLOM{i:03d}"
        setattr(TestProduct100SoloRevenueOsMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct100SoloRevenueOsMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        tr = 10000 + k * 1000
        setattr(TestProduct100SoloRevenueOsMini, f"test_rev_{k:02d}", lambda self, t=tr: self.assertGreater(cli.estimate_empire(t, 3.5, 29.0, 26.0, 7.0)["annual_net_profit_usd"], 0))
        setattr(TestProduct100SoloRevenueOsMini, f"test_sha_{k:02d}", lambda self, t=tr: self.assertEqual(len(cli.estimate_empire(t, 3.5, 29.0, 26.0, 7.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
