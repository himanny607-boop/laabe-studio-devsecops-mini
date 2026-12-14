#!/usr/bin/env python3
"""Unit tests for OAuthPKCEPasskeyRevoke Mini (165 PASS · LS-203 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import oauth_pkce_passkey_revoke_mini as mod

VULN = {
    "pkce_required": False,
    "pkce_method": "plain",
    "allowed_grants": ["implicit", "password"],
    "redirect_uri_matching": "wildcard",
    "jwt_allowed_algs": ["none", "HS256"],
    "refresh_token_rotation": False,
    "refresh_reuse_family_revoke": False,
    "webauthn_user_verification": "discouraged",
    "instant_revocation_denylist": False,
    "session_cookie": {"name": "sid", "http_only": False, "secure": False},
}

HARD = {
    "pkce_required": True,
    "pkce_method": "S256",
    "allowed_grants": ["authorization_code", "refresh_token"],
    "redirect_uri_matching": "exact",
    "jwt_allowed_algs": ["ES256", "EdDSA"],
    "refresh_token_rotation": True,
    "refresh_reuse_family_revoke": True,
    "webauthn_user_verification": "required",
    "instant_revocation_denylist": True,
    "session_cookie": {"name": "__Host-sid", "http_only": True, "secure": True},
}


class TestOAuthPKCEPasskeyRevokeMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_policy(VULN)}, {f"AUM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "oauth_pkce_passkey_revoke_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_verify_pkce(self) -> None:
        v = "LaabeStudio_ZeroTrust_PKCE_S256_Verifier_2026_SecureRandom_01"
        c = mod.pkce_s256(v)
        r = subprocess.run([sys.executable, "-B", str(ROOT / "oauth_pkce_passkey_revoke_mini.py"), "--verify-pkce", v, c], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["valid"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"AUM{i:03d}"
        setattr(TestOAuthPKCEPasskeyRevokeMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_policy(VULN)}))
        setattr(TestOAuthPKCEPasskeyRevokeMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_policy(HARD)}))
    for i in range(1, 51):
        v = f"LaabeStudio_ZeroTrust_PKCE_S256_Verifier_Item_{i:03d}_XYZ"
        setattr(TestOAuthPKCEPasskeyRevokeMini, f"test_pkce_valid_{i:02d}", lambda self, ver=v: self.assertTrue(mod.verify_pkce(ver, mod.pkce_s256(ver))))
    for i in range(1, 51):
        setattr(TestOAuthPKCEPasskeyRevokeMini, f"test_signcount_ok_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_sign_count_monotonic(n, n + 1)))
    for i in range(1, 45):
        setattr(TestOAuthPKCEPasskeyRevokeMini, f"test_signcount_clone_{i:02d}", lambda self, n=i: self.assertFalse(mod.is_sign_count_monotonic(n + 5, n)))


_gen()

if __name__ == "__main__":
    unittest.main()
