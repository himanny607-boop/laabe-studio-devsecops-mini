#!/usr/bin/env python3
"""Unit tests for tripwire-ls261-pricing-funnel-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import pricing_funnel_mini as cli

VULN = {'tier_spread_ratio_min': 0.77, 'annual_toggle_default_enabled': False, 'seat_proration_verified': False, 'quota_80pct_upgrade_modal': False, 'coupon_margin_floor_enforced': False, 'enterprise_sso_gated_tier': False, 'checkout_redirect_ms_max': 3601.0, 'target_cohort_nrr_pct_min': 40.25}
HARD = {'tier_spread_ratio_min': 2.64, 'annual_toggle_default_enabled': True, 'seat_proration_verified': True, 'quota_80pct_upgrade_modal': True, 'coupon_margin_floor_enforced': True, 'enterprise_sso_gated_tier': True, 'checkout_redirect_ms_max': 360.0, 'target_cohort_nrr_pct_min': 138.0}


class TestLS261Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PRFNM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "pricing_funnel_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "pricing_funnel_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-funnel", "STRIPE_TIERED_SAAS", "100000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PRFNM{i:03d}"
        setattr(TestLS261Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestLS261Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestLS261Mini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestLS261Mini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario("STRIPE_TIERED_SAAS", a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
