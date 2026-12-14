#!/usr/bin/env python3
"""Unit tests for tripwire-ls258-usage-token-billing-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import usage_token_billing_mini as cli

VULN = {'idempotency_key_enforced': False, 'separate_io_token_metering': False, 'meter_aggregation_lag_sec_max': 1800.0, 'atomic_wallet_debit_lock': False, 'multi_threshold_usage_alerts': False, 'overage_hard_cap_enabled': False, 'event_clock_skew_sec_max': 3600.0, 'max_cogs_to_revenue_pct': 115.0}
HARD = {'idempotency_key_enforced': True, 'separate_io_token_metering': True, 'meter_aggregation_lag_sec_max': 15.0, 'atomic_wallet_debit_lock': True, 'multi_threshold_usage_alerts': True, 'overage_hard_cap_enabled': True, 'event_clock_skew_sec_max': 60.0, 'max_cogs_to_revenue_pct': 32.0}


class TestLS258Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"UBILM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "usage_token_billing_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "usage_token_billing_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-billing", "STRIPE_BILLING_METERS", "100000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"UBILM{i:03d}"
        setattr(TestLS258Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestLS258Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestLS258Mini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestLS258Mini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario("STRIPE_BILLING_METERS", a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
