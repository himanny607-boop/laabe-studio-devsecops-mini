#!/usr/bin/env python3
"""Unit tests for JWT & JWKS KeyRotation & AlgorithmConfusion Mini (168 PASS · LS-208 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import jwt_jwks_alg_shield_mini as mod

VULN = {
    "allowed_algs": ["none", "HS256", "RS256"],
    "allow_unsigned": True,
    "allow_jku_x5u_fetch": True,
    "accept_embedded_jwk": True,
    "kid_regex_validated": False,
    "verify_iss": False,
    "verify_aud": False,
    "access_token_ttl_sec": 7200,
    "clock_skew_leeway_sec": 300,
    "dual_key_overlap_enabled": False,
    "jwks_uri": "http://auth.internal/jwks.json",
    "private_jwk_fields_exposed": True,
}

HARD = {
    "allowed_algs": ["ES256", "EdDSA"],
    "allow_unsigned": False,
    "allow_jku_x5u_fetch": False,
    "accept_embedded_jwk": False,
    "kid_regex_validated": True,
    "verify_iss": True,
    "verify_aud": True,
    "access_token_ttl_sec": 600,
    "clock_skew_leeway_sec": 30,
    "dual_key_overlap_enabled": True,
    "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
    "private_jwk_fields_exposed": False,
}


class TestJwtJwksAlgShieldMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_jwt_policy(VULN)}, {f"JWKM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_jwt_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "jwt_jwks_alg_shield_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_alg(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "jwt_jwks_alg_shield_mini.py"), "--check-alg", "ES256", "ES256,EdDSA"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["safe"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "jwt_jwks_alg_shield_mini.py"), "--check-alg", "none", "ES256,EdDSA"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"JWKM{i:03d}"
        setattr(TestJwtJwksAlgShieldMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_jwt_policy(VULN)}))
        setattr(TestJwtJwksAlgShieldMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_jwt_policy(HARD)}))
    for i in range(1, 51):
        alg = ("ES256", "RS256", "EdDSA", "PS256", "ES384")[i % 5]
        setattr(TestJwtJwksAlgShieldMini, f"test_alg_allow_{i:02d}", lambda self, a=alg: self.assertTrue(mod.is_alg_safe(a, [a])))
    for i in range(1, 51):
        bad = ("none", "HS256", "HS512")[i % 3]
        setattr(TestJwtJwksAlgShieldMini, f"test_alg_block_{i:02d}", lambda self, b=bad: self.assertFalse(mod.is_alg_safe(b, ["ES256", "EdDSA"])))
    for i in range(1, 48):
        kid = f"key-2026-{i:04d}"
        setattr(TestJwtJwksAlgShieldMini, f"test_valid_kid_{i:02d}", lambda self, k=kid: self.assertTrue(mod.is_valid_kid(k)))


_gen()

if __name__ == "__main__":
    unittest.main()
