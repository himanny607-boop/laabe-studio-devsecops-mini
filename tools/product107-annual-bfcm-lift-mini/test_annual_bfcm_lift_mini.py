#!/usr/bin/env python3
"""Unit tests for product107-annual-bfcm-lift-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import annual_bfcm_lift_mini as cli

VULN = {"annual_migration_discount_pct": 5.0, "one_click_prorated_upgrade": False, "bfcm_vip_early_access_48h": False, "first_year_promo_bounded": False, "cyber_week_hard_expiry_locked": False, "bonus_value_stack_included": False, "cancel_save_annual_offer": False, "annual_renewal_notice_7d": False}
HARD = {"annual_migration_discount_pct": 25.0, "one_click_prorated_upgrade": True, "bfcm_vip_early_access_48h": True, "first_year_promo_bounded": True, "cyber_week_hard_expiry_locked": True, "bonus_value_stack_included": True, "cancel_save_annual_offer": True, "annual_renewal_notice_7d": True}


class TestProduct107Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"ABFCM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_annual_lift(2500, 79.0, 20.0, 14.0)
        self.assertGreater(r["annual_cash_unlock_usd"], 100000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "annual_bfcm_lift_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "annual_bfcm_lift_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-lift", "2500", "79", "20", "14"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_cash_unlock_usd"], 100000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"ABFCM{i:03d}"
        setattr(TestProduct107Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct107Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        subs = 1000 + k * 250
        setattr(TestProduct107Mini, f"test_lift_{k:02d}", lambda self, s=subs: self.assertGreater(cli.estimate_annual_lift(s, 79.0, 20.0, 14.0)["annual_cash_unlock_usd"], 50000.0))
        setattr(TestProduct107Mini, f"test_sha_{k:02d}", lambda self, s=subs: self.assertEqual(len(cli.estimate_annual_lift(s, 79.0, 20.0, 14.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
