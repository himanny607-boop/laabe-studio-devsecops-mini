#!/usr/bin/env python3
"""Unit tests for Multi-Cloud Secrets Rotation & KMS Envelope Mini (168 PASS · LS-210 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import multicloud_secrets_kms_mini as mod

VULN = {
    "hardcoded_secrets_found": True,
    "envelope_enabled": False,
    "cipher": "AES-128-CBC",
    "vault_root_token_used": True,
    "kms_wildcard_policy": True,
    "auto_rotation_enabled": False,
    "rotation_days": 365,
    "dual_secret_grace_minutes": 0,
    "aad_context_bound": False,
}

HARD = {
    "hardcoded_secrets_found": False,
    "envelope_enabled": True,
    "cipher": "AES-256-GCM",
    "vault_root_token_used": False,
    "kms_wildcard_policy": False,
    "auto_rotation_enabled": True,
    "rotation_days": 30,
    "dual_secret_grace_minutes": 60,
    "aad_context_bound": True,
}


class TestMultiCloudSecretsKmsMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_secrets_policy(VULN)}, {f"MCSM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_secrets_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "multicloud_secrets_kms_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_envelope_ok_and_block(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "multicloud_secrets_kms_mini.py"), "--check-envelope", "AES-256-GCM", "256", "96"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["valid"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "multicloud_secrets_kms_mini.py"), "--check-envelope", "AES-128-CBC", "128", "64"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"MCSM{i:03d}"
        setattr(TestMultiCloudSecretsKmsMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_secrets_policy(VULN)}))
        setattr(TestMultiCloudSecretsKmsMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_secrets_policy(HARD)}))
    for i in range(1, 51):
        ciph = ("AES-256-GCM", "CHACHA20-POLY1305")[i % 2]
        setattr(TestMultiCloudSecretsKmsMini, f"test_env_ok_{i:02d}", lambda self, c=ciph: self.assertTrue(mod.is_envelope_valid(c, 256, 96, True)))
    for i in range(1, 51):
        bad = ("AES-128-CBC", "DES-EDE3", "RC4", "NONE", "AES-128-ECB")[i % 5]
        setattr(TestMultiCloudSecretsKmsMini, f"test_env_block_{i:02d}", lambda self, c=bad: self.assertFalse(mod.is_envelope_valid(c, 128, 64, False)))
    for i in range(1, 48):
        setattr(TestMultiCloudSecretsKmsMini, f"test_rot_win_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_rotation_window_valid(min(90, n), 15 + n * 5)))


_gen()

if __name__ == "__main__":
    unittest.main()
