#!/usr/bin/env python3
"""Unit tests for tripwire-ls255-sub-recovery-dunning-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import sub_recovery_dunning_mini as cli

VULN = {'smart_retries_ml_enabled': False, 'card_account_updater_enabled': False, 'pre_dunning_expiry_days_min': 2.0, 'hard_decline_suppression_active': False, 'sca_off_session_fallback_url': False, 'dunning_webhook_idempotency_ok': False, 'grace_period_days_min': 0.0, 'dunning_audit_sha256_sealed': False}
HARD = {'smart_retries_ml_enabled': True, 'card_account_updater_enabled': True, 'pre_dunning_expiry_days_min': 21.0, 'hard_decline_suppression_active': True, 'sca_off_session_fallback_url': True, 'dunning_webhook_idempotency_ok': True, 'grace_period_days_min': 10.0, 'dunning_audit_sha256_sealed': True}


class TestSubRecoveryDunningMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SUBRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_scenario("B2B_SAAS_STRIPE_BILLING", 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "sub_recovery_dunning_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "sub_recovery_dunning_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-dunning", *['B2B_SAAS_STRIPE_BILLING', '1800000', '6.2', '38']], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SUBRM{i:03d}"
        setattr(TestSubRecoveryDunningMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestSubRecoveryDunningMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestSubRecoveryDunningMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_scenario(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 73):
        amt = 2000 + k * 500
        setattr(TestSubRecoveryDunningMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_scenario("B2B_SAAS_STRIPE_BILLING", t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestSubRecoveryDunningMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_scenario("B2B_SAAS_STRIPE_BILLING", t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
