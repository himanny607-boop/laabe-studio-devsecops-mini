#!/usr/bin/env python3
"""Unit tests for product111-saas-pricing-arpu-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_pricing_arpu_mini as cli

VULN = {
    "tier_spread_ratio": 1.2,
    "annual_toggle_default_on": False,
    "annual_discount_pct": 5.0,
    "value_metric_aligned": False,
    "quota_80pct_upgrade_prompt": False,
    "sso_scim_enterprise_gated": False,
    "grandfather_notice_days": 3.0,
    "coupon_margin_floor_pct": 40.0,
}
HARD = {
    "tier_spread_ratio": 2.8,
    "annual_toggle_default_on": True,
    "annual_discount_pct": 20.0,
    "value_metric_aligned": True,
    "quota_80pct_upgrade_prompt": True,
    "sso_scim_enterprise_gated": True,
    "grandfather_notice_days": 30.0,
    "coupon_margin_floor_pct": 75.0,
}


class TestProduct111Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PRCM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_arpu(1200.0, 129.0, 22.0, 55.0)
        self.assertGreater(r["annual_arr_lift_usd"], 250000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_pricing_arpu_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "saas_pricing_arpu_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-arpu", "1200", "129", "22", "55"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_arr_lift_usd"], 250000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PRCM{i:03d}"
        setattr(TestProduct111Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct111Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        accts = 300 + k * 25
        setattr(TestProduct111Mini, f"test_arpu_{k:02d}", lambda self, a=accts: self.assertGreater(cli.estimate_arpu(a, 119.0, 20.0, 50.0)["annual_arr_lift_usd"], 50000.0))
        setattr(TestProduct111Mini, f"test_sha_{k:02d}", lambda self, a=accts: self.assertEqual(len(cli.estimate_arpu(a, 119.0, 20.0, 50.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
