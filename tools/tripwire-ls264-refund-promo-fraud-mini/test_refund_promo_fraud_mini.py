#!/usr/bin/env python3
"""Unit tests for tripwire-ls264-refund-promo-fraud-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import refund_promo_fraud_mini as cli

VULN = {'coupon_stacking_blocked': False, 'email_plus_alias_normalized': False, 'disposable_email_blocked': False, 'max_refunds_per_90d': 10, 'payment_fingerprint_trial_locked': False, 'ce30_evidence_logged': False, 'threeds2_high_risk_enforced': False, 'carrier_scan_required_for_refund': False}
HARD = {'coupon_stacking_blocked': True, 'email_plus_alias_normalized': True, 'disposable_email_blocked': True, 'max_refunds_per_90d': 1, 'payment_fingerprint_trial_locked': True, 'ce30_evidence_logged': True, 'threeds2_high_risk_enforced': True, 'carrier_scan_required_for_refund': True}


class TestLS264Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"RFABM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "refund_promo_fraud_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "refund_promo_fraud_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-fraud", "SAAS_MULTI_COUPON_ABUSE", "10000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"RFABM{i:03d}"
        setattr(TestLS264Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestLS264Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestLS264Mini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestLS264Mini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario("SAAS_MULTI_COUPON_ABUSE", a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
