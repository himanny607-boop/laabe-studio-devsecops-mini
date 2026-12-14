#!/usr/bin/env python3
"""Unit tests for product105-dtc-ltv-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import dtc_ltv_mini as cli

VULN = {"tcpa_express_consent_verified": False, "sms_quiet_hours_enforced": False, "one_click_post_purchase_upsell": False, "repeat_purchase_90d_pct_min": 12.0, "vip_tier_segmentation_active": False, "sms_monthly_freq_cap_max": 12, "post_promo_gross_margin_pct": 30.0, "predictive_replenishment_armed": False}
HARD = {"tcpa_express_consent_verified": True, "sms_quiet_hours_enforced": True, "one_click_post_purchase_upsell": True, "repeat_purchase_90d_pct_min": 36.0, "vip_tier_segmentation_active": True, "sms_monthly_freq_cap_max": 3, "post_promo_gross_margin_pct": 64.0, "predictive_replenishment_armed": True}


class TestProduct105DtcLtvMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"DTCFM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_ltv_lift(2400, 78.0, 34.0, 42.0)
        self.assertGreater(r["annual_ltv_lift_usd"], 50000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "dtc_ltv_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "dtc_ltv_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-ltv", "2400", "78", "34", "42"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_ltv_lift_usd"], 50000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"DTCFM{i:03d}"
        setattr(TestProduct105DtcLtvMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct105DtcLtvMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        orders = 1000 + k * 250
        setattr(TestProduct105DtcLtvMini, f"test_ltv_{k:02d}", lambda self, o=orders: self.assertGreater(cli.estimate_ltv_lift(o, 78.0, 34.0, 42.0)["annual_ltv_lift_usd"], 10000.0))
        setattr(TestProduct105DtcLtvMini, f"test_sha_{k:02d}", lambda self, o=orders: self.assertEqual(len(cli.estimate_ltv_lift(o, 78.0, 34.0, 42.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
