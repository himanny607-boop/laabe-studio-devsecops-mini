#!/usr/bin/env python3
"""Unit tests for tripwire-ls243-treasury-reconcile-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import treasury_reconcile_mini as cli

VULN = {'stripe_balance_tx_matched': False, 'paypal_reserve_fee_reconciled': False, 'camt053_or_mt940_ingested': False, 'duplicate_payout_guard_active': False, 'unapplied_cash_aging_hours_max': 240, 'fee_variance_bps_max': 38.0, 'manual_writeoff_dual_approved': False, 'reconciliation_sha256_sealed': False}
HARD = {'stripe_balance_tx_matched': True, 'paypal_reserve_fee_reconciled': True, 'camt053_or_mt940_ingested': True, 'duplicate_payout_guard_active': True, 'unapplied_cash_aging_hours_max': 48, 'fee_variance_bps_max': 5.0, 'manual_writeoff_dual_approved': True, 'reconciliation_sha256_sealed': True}


class TestTreasuryReconcileMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"TREASM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_reconciliation("STRIPE_US_PAYOUT_T2", 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "treasury_reconcile_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "treasury_reconcile_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-reconciliation", *["STRIPE_US_PAYOUT_T2", "500000", "22", "18"]], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"TREASM{i:03d}"
        setattr(TestTreasuryReconcileMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestTreasuryReconcileMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestTreasuryReconcileMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_reconciliation(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 67):
        amt = 2000 + k * 500
        setattr(TestTreasuryReconcileMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_reconciliation("STRIPE_US_PAYOUT_T2", t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestTreasuryReconcileMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_reconciliation("STRIPE_US_PAYOUT_T2", t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
