#!/usr/bin/env python3
"""Unit tests for SAML 2.0 SSO IdP Assertion Signature & XSW Audit Mini (168 PASS · LS-215 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import saml2_sso_idp_audit_mini as mod

VULN = {
    "want_assertions_signed": False,
    "xsw_strict_signed_subtree": False,
    "allow_dtd_or_xxe": True,
    "algorithm": "rsa-sha1",
    "reject_nameid_comments": False,
    "assertion_replay_cache": False,
    "clock_skew_seconds": 300,
    "verified_domain_lock": False,
}

HARD = {
    "want_assertions_signed": True,
    "xsw_strict_signed_subtree": True,
    "allow_dtd_or_xxe": False,
    "algorithm": "rsa-sha256",
    "reject_nameid_comments": True,
    "assertion_replay_cache": True,
    "clock_skew_seconds": 60,
    "verified_domain_lock": True,
}


class TestSaml2SsoIdpAuditMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_saml_policy(VULN)}, {f"SMLM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_saml_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "saml2_sso_idp_audit_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_assertion_ok_and_block(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "saml2_sso_idp_audit_mini.py"), "--check-assertion", "rsa-sha256", "1", "alice@acme.example", "acme.example"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["valid"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "saml2_sso_idp_audit_mini.py"), "--check-assertion", "rsa-sha1", "2", "alice@evil.example", "acme.example"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    algs = ("rsa-sha256", "rsa-sha384", "rsa-sha512", "ecdsa-sha256")
    for i in range(1, 9):
        rid = f"SMLM{i:03d}"
        setattr(TestSaml2SsoIdpAuditMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_saml_policy(VULN)}))
        setattr(TestSaml2SsoIdpAuditMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_saml_policy(HARD)}))
    for i in range(1, 51):
        a = algs[i % len(algs)]
        setattr(TestSaml2SsoIdpAuditMini, f"test_assert_ok_{i:02d}", lambda self, alg=a, n=i: self.assertTrue(mod.is_assertion_valid(alg, 1, f"u{n}@acme.example", "acme.example", n % 90)))
    for i in range(1, 51):
        bad_nid = "admin@acme.example<!--@evil.example-->" if i % 2 else "admin@evil.example"
        setattr(TestSaml2SsoIdpAuditMini, f"test_assert_block_{i:02d}", lambda self, nid=bad_nid, n=i: self.assertFalse(mod.is_assertion_valid("rsa-sha1" if n % 3 == 0 else "rsa-sha256", 2 if n % 5 == 0 else 1, nid, "acme.example", 0)))
    for i in range(1, 48):
        setattr(TestSaml2SsoIdpAuditMini, f"test_relay_ok_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_relay_state_safe(f"/app/org/{n}")))


_gen()

if __name__ == "__main__":
    unittest.main()
