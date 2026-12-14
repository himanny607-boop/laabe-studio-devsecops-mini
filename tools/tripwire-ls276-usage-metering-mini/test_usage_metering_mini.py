#!/usr/bin/env python3
"""Unit tests for tripwire-ls276-usage-metering-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import usage_metering_mini as cli

VULN = {'idempotency_key_enforced': False, 'atomic_credit_cas_enabled': False, 'hard_cap_cutoff_ms': 12000.0, 'integer_microcent_ledger': False, 'meter_dlq_replay_armed': False, 'recon_drift_pct': 4.8, 'free_tier_abuse_fence_on': False, 'late_event_window_hours': 240.0}
HARD = {'idempotency_key_enforced': True, 'atomic_credit_cas_enabled': True, 'hard_cap_cutoff_ms': 1500.0, 'integer_microcent_ledger': True, 'meter_dlq_replay_armed': True, 'recon_drift_pct': 0.25, 'free_tier_abuse_fence_on': True, 'late_event_window_hours': 24.0}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"USGMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'usage_metering_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'usage_metering_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-usage-metering', 'STRIPE_METER_EVENTS_V2_AGG', "10000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"USGMM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('STRIPE_METER_EVENTS_V2_AGG', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
