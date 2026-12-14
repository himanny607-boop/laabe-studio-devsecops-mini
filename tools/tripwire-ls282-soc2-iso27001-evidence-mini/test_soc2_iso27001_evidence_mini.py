#!/usr/bin/env python3
"""Unit tests for tripwire-ls282-soc2-iso27001-evidence-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import soc2_iso27001_evidence_mini as cli

VULN = {'worm_evidence_vault_enabled': False, 'max_evidence_age_days': 370.0, 'fido2_mfa_enforced': False, 'two_person_pr_gate_on': False, 'access_review_90d_signed': False, 'max_offboard_hours': 106.0, 'cloud_audit_log_intact': False, 'encryption_rest_transit_on': False}
HARD = {'worm_evidence_vault_enabled': True, 'max_evidence_age_days': 45.0, 'fido2_mfa_enforced': True, 'two_person_pr_gate_on': True, 'access_review_90d_signed': True, 'max_offboard_hours': 12.0, 'cloud_audit_log_intact': True, 'encryption_rest_transit_on': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SOCEM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'soc2_iso27001_evidence_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'soc2_iso27001_evidence_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-evidence', 'AWS_ORG_SOC2_TSC_CONTINUOUS', '140', '48', '95.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SOCEM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('AWS_ORG_SOC2_TSC_CONTINUOUS', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
