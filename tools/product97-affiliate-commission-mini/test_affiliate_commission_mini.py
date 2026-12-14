#!/usr/bin/env python3
"""Unit tests for product97-affiliate-commission-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import affiliate_commission_mini as cli

VULN = {'self_referral_blocked': False, 'brand_ppc_bidding_banned': False, 'tax_form_w9_w8ben_gated': False, 'clawback_window_days_min': 0, 'ftc_disclosure_mandated': False, 'recurring_commission_pct_max': 65.0, 'coupon_extension_excluded': False, 'affiliate_ledger_sha256_sealed': False}
HARD = {'self_referral_blocked': True, 'brand_ppc_bidding_banned': True, 'tax_form_w9_w8ben_gated': True, 'clawback_window_days_min': 30, 'ftc_disclosure_mandated': True, 'recurring_commission_pct_max': 35.0, 'coupon_extension_excluded': True, 'affiliate_ledger_sha256_sealed': True}


class TestAffiliateCommissionMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"AFFMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_program(40, 3.5, 199.0, 25.0)
        self.assertGreater(r["annual_net_retained_usd"], 150000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "affiliate_commission_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "affiliate_commission_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-program", *["40", "3.5", "199", "25"]], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_net_retained_usd"], 150000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"AFFMM{i:03d}"
        setattr(TestAffiliateCommissionMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestAffiliateCommissionMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        ap = 10 + k
        setattr(TestAffiliateCommissionMini, f"test_roi_{k:02d}", lambda self, p=ap: self.assertGreater(cli.estimate_program(p, 3.5, 199.0, 25.0)["annual_net_retained_usd"], 0))
        setattr(TestAffiliateCommissionMini, f"test_sha_{k:02d}", lambda self, p=ap: self.assertEqual(len(cli.estimate_program(p, 3.5, 199.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
