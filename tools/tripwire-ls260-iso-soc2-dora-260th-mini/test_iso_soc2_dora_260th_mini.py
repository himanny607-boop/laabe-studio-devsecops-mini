#!/usr/bin/env python3
"""Unit tests for tripwire-ls260-iso-soc2-dora-260th-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import iso_soc2_dora_260th_mini as cli

VULN = {'ict_risk_framework_approved': False, 'major_incident_notify_hours_max': 72.0, 'critical_service_rto_hours_max': 48.0, 'immutable_backup_rpo_min_max': 1440.0, 'fido2_admin_mfa_enforced': False, 'immutable_siem_retention_days_min': 14, 'critical_cve_patch_hours_max': 720.0, 'critical_vendor_exit_plan_tested': False}
HARD = {'ict_risk_framework_approved': True, 'major_incident_notify_hours_max': 2.0, 'critical_service_rto_hours_max': 1.5, 'immutable_backup_rpo_min_max': 5.0, 'fido2_admin_mfa_enforced': True, 'immutable_siem_retention_days_min': 730, 'critical_cve_patch_hours_max': 24.0, 'critical_vendor_exit_plan_tested': True}


class TestLS260Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"ISDRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "iso_soc2_dora_260th_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "iso_soc2_dora_260th_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-resilience", "ISO27001_2022_ANNEX_A", "100000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"ISDRM{i:03d}"
        setattr(TestLS260Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestLS260Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestLS260Mini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestLS260Mini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario("ISO27001_2022_ANNEX_A", a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
