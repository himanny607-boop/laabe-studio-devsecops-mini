#!/usr/bin/env python3
"""Unit tests for product119-price-increase-nrr-cli-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_price_increase_nrr_mini as cli

VULN = {
    "advance_notice_days": 7.0,
    "value_recap_shipped_included": False,
    "annual_grandfathering_bridge_on": False,
    "legacy_cohort_segmented": False,
    "max_surprise_uplift_pct": 45.0,
    "csm_high_acv_outreach_before_email": False,
    "stripe_price_versioning_immutable": False,
    "save_desk_downgrade_option_ready": False,
}
HARD = {
    "advance_notice_days": 60.0,
    "value_recap_shipped_included": True,
    "annual_grandfathering_bridge_on": True,
    "legacy_cohort_segmented": True,
    "max_surprise_uplift_pct": 12.0,
    "csm_high_acv_outreach_before_email": True,
    "stripe_price_versioning_immutable": True,
    "save_desk_downgrade_option_ready": True,
}


class TestProduct119Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"PRICM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_nrr_uplift(450.0, 349.0, 14.0, 95.5)
        self.assertGreater(r["annualized_nrr_arr_usd"], 1500000.0)
        self.assertGreater(r["projected_nrr_pct"], 100.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_price_increase_nrr_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "saas_price_increase_nrr_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-nrr-uplift", "450", "349", "14", "95.5"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annualized_nrr_arr_usd"], 1500000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PRICM{i:03d}"
        setattr(TestProduct119Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct119Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        cust = 180 + k * 15
        setattr(TestProduct119Mini, f"test_arr_{k:02d}", lambda self, c=cust: self.assertGreater(cli.estimate_nrr_uplift(c, 299.0, 12.0, 96.0)["annualized_nrr_arr_usd"], 500000.0))
        setattr(TestProduct119Mini, f"test_sha_{k:02d}", lambda self, c=cust: self.assertEqual(len(cli.estimate_nrr_uplift(c, 299.0, 12.0, 96.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
