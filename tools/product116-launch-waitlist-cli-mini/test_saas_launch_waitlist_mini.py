#!/usr/bin/env python3
"""Unit tests for product116-launch-waitlist-cli-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_launch_waitlist_mini as cli

VULN = {
    "waitlist_double_optin_warmed": False,
    "first_hour_ph_velocity_planned": False,
    "maker_first_comment_90s_demo": False,
    "zero_upvote_ring_spam_compliant": False,
    "waitlist_drip_5_touch_sequenced": False,
    "day1_annual_early_bird_cta": False,
    "self_serve_sandbox_under_60s": False,
    "founder_linkedin_x_thread_paired": False,
}
HARD = {
    "waitlist_double_optin_warmed": True,
    "first_hour_ph_velocity_planned": True,
    "maker_first_comment_90s_demo": True,
    "zero_upvote_ring_spam_compliant": True,
    "waitlist_drip_5_touch_sequenced": True,
    "day1_annual_early_bird_cta": True,
    "self_serve_sandbox_under_60s": True,
    "founder_linkedin_x_thread_paired": True,
}


class TestProduct116Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"LNCHM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_launch_arr(4200.0, 28.0, 14.0, 1188.0)
        self.assertGreater(r["projected_launch_arr_usd"], 50000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_launch_waitlist_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "saas_launch_waitlist_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-launch-arr", "4200", "28", "14", "1188"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["projected_launch_arr_usd"], 50000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"LNCHM{i:03d}"
        setattr(TestProduct116Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct116Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        signups = 1500 + k * 200
        setattr(TestProduct116Mini, f"test_arr_{k:02d}", lambda self, s=signups: self.assertGreater(cli.estimate_launch_arr(s, 26.0, 14.0, 1200.0)["projected_launch_arr_usd"], 10000.0))
        setattr(TestProduct116Mini, f"test_sha_{k:02d}", lambda self, s=signups: self.assertEqual(len(cli.estimate_launch_arr(s, 26.0, 14.0, 1200.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
