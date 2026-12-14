#!/usr/bin/env python3
"""Unit tests for product104-sponsor-cpm-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import sponsor_cpm_mini as cli

VULN = {'effective_cpm_floor_usd_min': 10.5, 'format_tier_pricing_separated': False, 'three_episode_bundle_offered': False, 'utm_vanity_link_enforced': False, 'upfront_deposit_pct_min': 15.0, 'sponsor_read_first_90s_hook': False, 'ftc_paid_partnership_disclosed': False, 'impression_make_good_floor_pct': 25.5}
HARD = {'effective_cpm_floor_usd_min': 49.0, 'format_tier_pricing_separated': True, 'three_episode_bundle_offered': True, 'utm_vanity_link_enforced': True, 'upfront_deposit_pct_min': 70.0, 'sponsor_read_first_90s_hook': True, 'ftc_paid_partnership_disclosed': True, 'impression_make_good_floor_pct': 119.0}


class TestProduct104SponsorCpmMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SPONM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_cpm_revenue(85000, 48.0, 3.0, 22.0)
        self.assertGreater(r["annualized_sponsor_revenue_usd"], 25000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "sponsor_cpm_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "sponsor_cpm_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-cpm", "85000", "48", "3", "22"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annualized_sponsor_revenue_usd"], 25000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SPONM{i:03d}"
        setattr(TestProduct104SponsorCpmMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct104SponsorCpmMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        reach = 30000 + k * 2500
        setattr(TestProduct104SponsorCpmMini, f"test_cpm_{k:02d}", lambda self, r=reach: self.assertGreater(cli.estimate_cpm_revenue(r, 45.0, 3.0, 18.0)["annualized_sponsor_revenue_usd"], 5000.0))
        setattr(TestProduct104SponsorCpmMini, f"test_sha_{k:02d}", lambda self, r=reach: self.assertEqual(len(cli.estimate_cpm_revenue(r, 45.0, 3.0, 18.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
