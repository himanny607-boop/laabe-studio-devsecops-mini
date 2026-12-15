#!/usr/bin/env python3
"""Unit tests for tripwire-ls304-sre-oncall-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import sre_oncall_mini as cli

VULN = {'min_actionable_page_pct': 21.25, 'slo_burn_rate_alerting_on': False, 'runbook_url_required_100pct': False, 'alert_dedup_grouping_enabled': False, 'max_night_pages_per_week': 18.0, 'max_escalation_ack_minutes': 70.0, 'cascade_suppression_active': False, 'flapping_hysteresis_5m_on': False}
HARD = {'min_actionable_page_pct': 127.5, 'slo_burn_rate_alerting_on': True, 'runbook_url_required_100pct': True, 'alert_dedup_grouping_enabled': True, 'max_night_pages_per_week': 1.0, 'max_escalation_ack_minutes': 7.5, 'cascade_suppression_active': True, 'flapping_hysteresis_5m_on': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SREAM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'sre_oncall_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'sre_oncall_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-alert-fatigue', 'PAGERDUTY_SLO_BURN_RATE_ALERT', '140.0', '38.0', '135.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SREAM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('PAGERDUTY_SLO_BURN_RATE_ALERT', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
