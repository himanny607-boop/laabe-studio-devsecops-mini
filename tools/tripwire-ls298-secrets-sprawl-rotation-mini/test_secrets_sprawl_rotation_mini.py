#!/usr/bin/env python3
"""Unit tests for tripwire-ls298-secrets-sprawl-rotation-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import secrets_sprawl_rotation_mini as cli

VULN = {'github_push_protection_on': False, 'oidc_keyless_ci_enforced': False, 'zero_active_leaked_tokens': False, 'max_static_key_age_days': 130.0, 'max_dynamic_lease_hours': 106.0, 'fork_pr_secrets_isolated': False, 'auto_key_rotation_enabled': False, 'ci_log_secret_masking_on': False}
HARD = {'github_push_protection_on': True, 'oidc_keyless_ci_enforced': True, 'zero_active_leaked_tokens': True, 'max_static_key_age_days': 15.0, 'max_dynamic_lease_hours': 12.0, 'fork_pr_secrets_isolated': True, 'auto_key_rotation_enabled': True, 'ci_log_secret_masking_on': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"SECRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'secrets_sprawl_rotation_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'secrets_sprawl_rotation_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-secrets-risk', 'GITHUB_PUSH_PROTECTION_ORG', '85.0', '42.0', '240.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SECRM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('GITHUB_PUSH_PROTECTION_ORG', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
