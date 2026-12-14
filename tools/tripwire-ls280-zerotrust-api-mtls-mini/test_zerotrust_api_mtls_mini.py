#!/usr/bin/env python3
"""Unit tests for tripwire-ls280-zerotrust-api-mtls-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import zerotrust_api_mtls_mini as cli

VULN = {'strict_mtls_enforced': False, 'tls13_aead_only': False, 'zero_wildcard_oauth_scopes': False, 'jwt_aud_iss_alg_pinned': False, 'mtls_cert_ttl_days': 120.0, 'oauth_scope_drift_blocked': False, 'sender_constrained_tokens_on': False, 'zero_static_api_keys': False}
HARD = {'strict_mtls_enforced': True, 'tls13_aead_only': True, 'zero_wildcard_oauth_scopes': True, 'jwt_aud_iss_alg_pinned': True, 'mtls_cert_ttl_days': 30.0, 'oauth_scope_drift_blocked': True, 'sender_constrained_tokens_on': True, 'zero_static_api_keys': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"ZTAM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'zerotrust_api_mtls_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'zerotrust_api_mtls_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-gateway', 'KONG_GATEWAY_MTLS_OAUTH2', "10000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"ZTAM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('KONG_GATEWAY_MTLS_OAUTH2', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
