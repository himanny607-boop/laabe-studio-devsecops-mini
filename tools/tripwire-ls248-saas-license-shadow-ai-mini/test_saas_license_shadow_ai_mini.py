#!/usr/bin/env python3
"""Unit tests for tripwire-ls248-saas-license-shadow-ai-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_license_shadow_ai_mini as cli

VULN = {'scim_deprovision_hours_max': 96.0, 'sso_enforced': False, 'shadow_ai_discovery_active': False, 'ai_zero_training_dpa': False, 'oauth_risk_tokens_revoked': False, 'dormant_reclaim_days_max': 120.0, 'virtual_card_spend_only': False, 'renewal_notice_days_min': 12.0}
HARD = {'scim_deprovision_hours_max': 15.6, 'sso_enforced': True, 'shadow_ai_discovery_active': True, 'ai_zero_training_dpa': True, 'oauth_risk_tokens_revoked': True, 'dormant_reclaim_days_max': 19.5, 'virtual_card_spend_only': True, 'renewal_notice_days_min': 69.0}


class TestSaasLicenseShadowAiMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SAASM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_scenario('SALESFORCE_ENTERPRISE', 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_license_shadow_ai_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "saas_license_shadow_ai_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-spend", *['SALESFORCE_ENTERPRISE', "50000", "3200", "85.5"]], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SAASM{i:03d}"
        setattr(TestSaasLicenseShadowAiMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestSaasLicenseShadowAiMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestSaasLicenseShadowAiMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_scenario(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 67):
        amt = 2000 + k * 500
        setattr(TestSaasLicenseShadowAiMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_scenario('SALESFORCE_ENTERPRISE', t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestSaasLicenseShadowAiMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_scenario('SALESFORCE_ENTERPRISE', t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
