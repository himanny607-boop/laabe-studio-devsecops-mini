#!/usr/bin/env python3
"""Unit tests for Product91 MIT Mini (176 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import agency_outreach_pricing_mini as cli

VULN = {
    "upfront_deposit_pct": 0,
    "ip_transfer_on_full_payment": False,
    "gross_margin_pct": 20.0,
    "proposal_tier_count": 1,
    "out_of_scope_exclusions_listed": False,
    "included_revision_rounds": 8,
    "net_payment_days": 60,
    "late_fee_work_pause_clause": False,
    "liability_cap_3mo_fees": False,
    "effective_hourly_rate_usd": 55.0,
    "risk_buffer_pct": 0.0,
}
HARD = {
    "upfront_deposit_pct": 50,
    "ip_transfer_on_full_payment": True,
    "gross_margin_pct": 68.0,
    "proposal_tier_count": 3,
    "out_of_scope_exclusions_listed": True,
    "included_revision_rounds": 2,
    "net_payment_days": 7,
    "late_fee_work_pause_clause": True,
    "liability_cap_3mo_fees": True,
    "effective_hourly_rate_usd": 195.0,
    "risk_buffer_pct": 20.0,
}


class TestAgencyOutreachPricingMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PRCGM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_three_tier_ordering(self) -> None:
        est = cli.estimate_pricing(40.0, 65.0, 65.0)
        self.assertLess(est["tier_good_usd"], est["tier_better_usd"])
        self.assertLess(est["tier_better_usd"], est["tier_best_usd"])

    def test_cli_list_rules_and_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "agency_outreach_pricing_mini.py"
        r1 = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(len(json.loads(r1.stdout)), 8)
        r2 = subprocess.run([sys.executable, "-B", str(p), "--estimate-pricing", "40", "65", "65"], capture_output=True, text=True)
        self.assertGreaterEqual(json.loads(r2.stdout)["gross_margin_pct"], 63.0)


def _gen() -> None:
    # 16 pos/neg rules
    for i in range(1, 9):
        rid = f"PRCGM{i:03d}"
        setattr(TestAgencyOutreachPricingMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestAgencyOutreachPricingMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 155 pricing & deposit matrix checks (55 + 50 + 50) -> Total 5 + 16 + 155 = 176
    for k in range(1, 56):
        hrs = float(k * 5)
        setattr(TestAgencyOutreachPricingMini, f"test_margin_{k:02d}", lambda self, h=hrs: self.assertGreaterEqual(cli.estimate_pricing(h, 65.0, 65.0)["gross_margin_pct"], 60.0))
    for k in range(1, 51):
        hrs = float(k * 8)
        setattr(TestAgencyOutreachPricingMini, f"test_deposit_{k:02d}", lambda self, h=hrs: self.assertEqual(cli.estimate_pricing(h, 70.0, 60.0)["deposit_50pct_usd"], round(cli.estimate_pricing(h, 70.0, 60.0)["tier_better_usd"] * 0.5, 2)))
    for k in range(1, 51):
        hrs = float(k * 6)
        setattr(TestAgencyOutreachPricingMini, f"test_ehr_{k:02d}", lambda self, h=hrs: self.assertGreater(cli.estimate_pricing(h, 65.0, 65.0)["effective_hourly_rate_usd"], 150.0))


_gen()

if __name__ == "__main__":
    unittest.main()
