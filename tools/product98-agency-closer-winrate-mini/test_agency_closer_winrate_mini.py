#!/usr/bin/env python3
"""Unit tests for product98-agency-closer-winrate-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import agency_closer_winrate_mini as cli

VULN = {'pain_cost_quantified': False, 'economic_buyer_identified': False, 'live_proposal_walkthrough': False, 'three_tier_anchoring': False, 'bamfam_calendar_locked': False, 'payback_days_max': 270.0, 'no_unreciprocated_discounts': False, 'call_recording_consent_logged': False}
HARD = {'pain_cost_quantified': True, 'economic_buyer_identified': True, 'live_proposal_walkthrough': True, 'three_tier_anchoring': True, 'bamfam_calendar_locked': True, 'payback_days_max': 63.0, 'no_unreciprocated_discounts': True, 'call_recording_consent_logged': True}


class TestAgencyCloserWinRateMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"CLSMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_pipeline(25, 80.0, 34.0, 15000.0)
        self.assertGreater(r["annual_new_revenue_usd"], 500000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "agency_closer_winrate_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "agency_closer_winrate_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-pipeline", "25", "80", "34", "15000"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_new_revenue_usd"], 500000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"CLSMM{i:03d}"
        setattr(TestAgencyCloserWinRateMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestAgencyCloserWinRateMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        cp = 10 + k
        setattr(TestAgencyCloserWinRateMini, f"test_roi_{k:02d}", lambda self, c=cp: self.assertGreater(cli.estimate_pipeline(c, 80.0, 34.0, 12000.0)["annual_new_revenue_usd"], 0))
        setattr(TestAgencyCloserWinRateMini, f"test_sha_{k:02d}", lambda self, c=cp: self.assertEqual(len(cli.estimate_pipeline(c, 80.0, 34.0, 12000.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
