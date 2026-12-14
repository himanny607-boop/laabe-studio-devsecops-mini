#!/usr/bin/env python3
"""Unit tests for product115-referral-g2-viral-arr-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_referral_g2_viral_arr_mini as cli

VULN = {
    "nps_promoter_trigger_on": False,
    "double_sided_credit_active": False,
    "g2_verified_review_sprint_on": False,
    "ftc_incentive_disclosure_clear": False,
    "champion_job_change_tracked": False,
    "one_click_forward_email_ready": False,
    "powered_by_artifact_viral_on": False,
    "crm_referral_attribution_synced": False,
}
HARD = {
    "nps_promoter_trigger_on": True,
    "double_sided_credit_active": True,
    "g2_verified_review_sprint_on": True,
    "ftc_incentive_disclosure_clear": True,
    "champion_job_change_tracked": True,
    "one_click_forward_email_ready": True,
    "powered_by_artifact_viral_on": True,
    "crm_referral_attribution_synced": True,
}


class TestProduct115Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"REFVM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_viral_arr(540.0, 18.0, 28.0, 14400.0)
        self.assertGreater(r["projected_new_arr_usd"], 100000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_referral_g2_viral_arr_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "saas_referral_g2_viral_arr_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-viral-arr", "540", "18", "28", "14400"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["projected_new_arr_usd"], 100000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"REFVM{i:03d}"
        setattr(TestProduct115Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct115Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        cust = 150 + k * 15
        setattr(TestProduct115Mini, f"test_arr_{k:02d}", lambda self, c=cust: self.assertGreater(cli.estimate_viral_arr(c, 18.0, 26.0, 12000.0)["projected_new_arr_usd"], 50000.0))
        setattr(TestProduct115Mini, f"test_sha_{k:02d}", lambda self, c=cust: self.assertEqual(len(cli.estimate_viral_arr(c, 18.0, 26.0, 12000.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
