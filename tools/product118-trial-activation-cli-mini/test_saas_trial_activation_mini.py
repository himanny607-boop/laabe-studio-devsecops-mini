#!/usr/bin/env python3
"""Unit tests for product118-trial-activation-cli-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_trial_activation_mini as cli

VULN = {
    "aha_event_explicitly_defined": False,
    "max_time_to_first_value_minutes": 45.0,
    "max_onboarding_checklist_steps": 12.0,
    "one_click_sample_data_seeded": False,
    "sso_google_oauth_signup_on": False,
    "behavior_triggered_nudges_on": False,
    "empty_states_have_primary_cta": False,
    "day7_activation_rate_pct": 14.0,
}
HARD = {
    "aha_event_explicitly_defined": True,
    "max_time_to_first_value_minutes": 4.5,
    "max_onboarding_checklist_steps": 4.0,
    "one_click_sample_data_seeded": True,
    "sso_google_oauth_signup_on": True,
    "behavior_triggered_nudges_on": True,
    "empty_states_have_primary_cta": True,
    "day7_activation_rate_pct": 48.0,
}


class TestProduct118Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"ACTVM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_trial_mrr(1400.0, 38.0, 20.0, 249.0)
        self.assertGreater(r["annualized_new_arr_usd"], 300000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_trial_activation_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "saas_trial_activation_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-trial-mrr", "1400", "38", "20", "249"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annualized_new_arr_usd"], 300000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"ACTVM{i:03d}"
        setattr(TestProduct118Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct118Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        signups = 500 + k * 20
        setattr(TestProduct118Mini, f"test_arr_{k:02d}", lambda self, s=signups: self.assertGreater(cli.estimate_trial_mrr(s, 38.0, 20.0, 249.0)["annualized_new_arr_usd"], 100000.0))
        setattr(TestProduct118Mini, f"test_sha_{k:02d}", lambda self, s=signups: self.assertEqual(len(cli.estimate_trial_mrr(s, 38.0, 20.0, 249.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
