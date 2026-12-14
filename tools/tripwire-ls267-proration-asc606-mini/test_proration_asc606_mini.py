#!/usr/bin/env python3
"""Unit tests for tripwire-ls267-proration-asc606-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import proration_asc606_mini as cli

VULN = {'proration_second_level_precision': False, 'invoice_preview_before_commit': False, 'asc606_performance_oblig_split': False, 'daily_deferred_rev_reconciled': False, 'subscription_update_idempotent': False, 'downgrade_credit_note_governed': False, 'asc606_fx_rate_locked_at_close': False, 'asc606_mod_prospective_tagged': False}
HARD = {'proration_second_level_precision': True, 'invoice_preview_before_commit': True, 'asc606_performance_oblig_split': True, 'daily_deferred_rev_reconciled': True, 'subscription_update_idempotent': True, 'downgrade_credit_note_governed': True, 'asc606_fx_rate_locked_at_close': True, 'asc606_mod_prospective_tagged': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PRORM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'proration_asc606_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'proration_asc606_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-proration', 'STRIPE_MIDCYCLE_SEAT_UPGRADE', "10000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PRORM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('STRIPE_MIDCYCLE_SEAT_UPGRADE', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
