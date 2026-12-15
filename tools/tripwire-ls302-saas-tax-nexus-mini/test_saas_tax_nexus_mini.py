#!/usr/bin/env python3
"""Unit tests for tripwire-ls302-saas-tax-nexus-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_tax_nexus_mini as cli

VULN = {'rolling_nexus_monitor_on': False, 'nexus_alert_threshold_pct': 330.0, 'rooftop_tax_rate_verified': False, 'saas_tax_codes_mapped': False, 'eu_vat_oss_compliant': False, 'b2b_vat_id_validated': False, 'exemption_cert_vault_active': False, 'two_location_proofs_stored': False}
HARD = {'rolling_nexus_monitor_on': True, 'nexus_alert_threshold_pct': 40.0, 'rooftop_tax_rate_verified': True, 'saas_tax_codes_mapped': True, 'eu_vat_oss_compliant': True, 'b2b_vat_id_validated': True, 'exemption_cert_vault_active': True, 'two_location_proofs_stored': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"STAXM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'saas_tax_nexus_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'saas_tax_nexus_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-tax-exposure', 'US_45_STATE_ECONOMIC_NEXUS', '1200000.0', '24.0', '22.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"STAXM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('US_45_STATE_ECONOMIC_NEXUS', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
