#!/usr/bin/env python3
"""Unit tests for CFEdgeWAFBotShield Mini (165 PASS · LS-202 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import cf_edge_waf_botshield_mini as mod

VULN = {
    "waf_mode": "log",
    "owasp_managed_enabled": False,
    "rate_limited_paths": [],
    "origin_mtls_enabled": False,
    "plaintext_secrets_in_vars": True,
    "bot_shield_enabled": False,
    "client_ip_header": "X-Forwarded-For",
    "cors_allow_origin": "*",
    "cors_allow_credentials": True,
    "cache_bypass_on_auth_cookie": False,
}

HARD = {
    "waf_mode": "block",
    "owasp_managed_enabled": True,
    "rate_limited_paths": ["/login", "/api/auth", "/checkout"],
    "origin_mtls_enabled": True,
    "plaintext_secrets_in_vars": False,
    "bot_shield_enabled": True,
    "client_ip_header": "CF-Connecting-IP",
    "cors_allow_origin": "https://app.example.com",
    "cors_allow_credentials": True,
    "cache_bypass_on_auth_cookie": True,
}


class TestCFEdgeWAFBotShieldMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_policy(VULN)}, {f"CFWM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "cf_edge_waf_botshield_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_eval_req_block(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "cf_edge_waf_botshield_mini.py"), "--eval-req", "/login?id=1 UNION SELECT 1", "Mozilla/5.0"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(json.loads(r.stdout)["action"], "BLOCK")


def _gen() -> None:
    for i in range(1, 9):
        rid = f"CFWM{i:03d}"
        setattr(TestCFEdgeWAFBotShieldMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_policy(VULN)}))
        setattr(TestCFEdgeWAFBotShieldMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_policy(HARD)}))
    for i in range(1, 51):
        setattr(TestCFEdgeWAFBotShieldMini, f"test_waf_block_{i:02d}", lambda self, n=i: self.assertEqual(mod.eval_request(f"/item/{n}?q=<script>alert(1)</script>", "Mozilla/5.0"), "BLOCK"))
    for i in range(1, 51):
        setattr(TestCFEdgeWAFBotShieldMini, f"test_bot_challenge_{i:02d}", lambda self, n=i: self.assertEqual(mod.eval_request(f"/api/v1/data/{n}", "sqlmap/1.8"), "CHALLENGE"))
    for i in range(1, 45):
        setattr(TestCFEdgeWAFBotShieldMini, f"test_sliding_allow_{i:02d}", lambda self, n=i: self.assertTrue(mod.sliding_window_allow(10, n % 40, 0.5, 60)))


_gen()

if __name__ == "__main__":
    unittest.main()
