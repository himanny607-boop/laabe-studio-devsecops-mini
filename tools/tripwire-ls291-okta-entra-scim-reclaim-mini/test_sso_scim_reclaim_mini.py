#!/usr/bin/env python3
"""Unit tests for tripwire-ls291-okta-entra-scim-reclaim-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import sso_scim_reclaim_mini as cli

VULN = {'max_scim_deprov_minutes': 70.0, 'local_password_bypass_blocked': False, 'max_dormant_seat_days': 130.0, 'shadow_oauth_consent_blocked': False, 'fido2_phishing_resistant_mfa': False, 'daily_hris_orphan_reconcile': False, 'max_contractor_ttl_days': 370.0, 'scim_dlq_alert_enabled': False}
HARD = {'max_scim_deprov_minutes': 7.5, 'local_password_bypass_blocked': True, 'max_dormant_seat_days': 15.0, 'shadow_oauth_consent_blocked': True, 'fido2_phishing_resistant_mfa': True, 'daily_hris_orphan_reconcile': True, 'max_contractor_ttl_days': 45.0, 'scim_dlq_alert_enabled': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SSORM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'sso_scim_reclaim_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'sso_scim_reclaim_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-scim-reclaim', 'OKTA_HRIS_SCIM_15M_REVOKE', '850', '14.0', '48.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SSORM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('OKTA_HRIS_SCIM_15M_REVOKE', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
