#!/usr/bin/env python3
"""Unit tests for tripwire-ls292-api-ratelimit-bot-shield-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import api_ratelimit_bot_shield_mini as cli

VULN = {'edge_rate_limit_enabled': False, 'ai_crawler_waf_blocked': False, 'cost_weighted_quotas_on': False, 'max_page_size_limit': 410.0, 'max_graphql_depth': 34.0, 'max_auth_rpm': 50.0, 'max_request_kb': 4106.0, 'ja4_bot_challenge_on': False}
HARD = {'edge_rate_limit_enabled': True, 'ai_crawler_waf_blocked': True, 'cost_weighted_quotas_on': True, 'max_page_size_limit': 50.0, 'max_graphql_depth': 3.0, 'max_auth_rpm': 5.0, 'max_request_kb': 512.0, 'ja4_bot_challenge_on': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"ABOTM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'api_ratelimit_bot_shield_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'api_ratelimit_bot_shield_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-api-shield', 'EDGE_TOKEN_BUCKET_REDIS_WAF', '42.0', '28.0', '3.8'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"ABOTM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('EDGE_TOKEN_BUCKET_REDIS_WAF', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
