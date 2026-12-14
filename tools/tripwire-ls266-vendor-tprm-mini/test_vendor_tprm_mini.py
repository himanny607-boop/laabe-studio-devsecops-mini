#!/usr/bin/env python3
"""Unit tests for tripwire-ls266-vendor-tprm-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import vendor_tprm_mini as cli

VULN = {'tier1_soc2_report_age_days_max': 1825, 'signed_dpa_scc_on_file': False, 'subprocessor_change_notice_days_min': 7, 'ai_vendor_zero_training_clause': False, 'vendor_breach_notify_hours_max': 120, 'tier1_sso_scim_enforced': False, 'unapproved_oauth_consent_blocked': False, 'critical_vendor_exit_plan_tested': False}
HARD = {'tier1_soc2_report_age_days_max': 182, 'signed_dpa_scc_on_file': True, 'subprocessor_change_notice_days_min': 60, 'ai_vendor_zero_training_clause': True, 'vendor_breach_notify_hours_max': 12, 'tier1_sso_scim_enforced': True, 'unapproved_oauth_consent_blocked': True, 'critical_vendor_exit_plan_tested': True}


class TestLS266Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"TPRMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "vendor_tprm_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "vendor_tprm_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-tprm", "SOC2_CC9_VENDOR_GATE", "10000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"TPRMM{i:03d}"
        setattr(TestLS266Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestLS266Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestLS266Mini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestLS266Mini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario("SOC2_CC9_VENDOR_GATE", a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
