#!/usr/bin/env python3
"""Unit tests for S3 & R2 Presigned Leak Shield Mini (166 PASS · LS-206 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import s3_r2_presigned_shield_mini as mod

VULN = {
    "block_public_access": False,
    "r2_dev_public_enabled": True,
    "enforce_https_secure_transport": False,
    "default_encryption": "none",
    "presigned_put_max_ttl_sec": 86400,
    "object_ownership": "ObjectWriter",
    "versioning_enabled": False,
    "object_lock_enabled": False,
    "cors_allowed_origins": ["*"],
    "signature_version": "s3v2",
}

HARD = {
    "block_public_access": True,
    "r2_dev_public_enabled": False,
    "enforce_https_secure_transport": True,
    "default_encryption": "sse-kms",
    "presigned_put_max_ttl_sec": 300,
    "object_ownership": "BucketOwnerEnforced",
    "versioning_enabled": True,
    "object_lock_enabled": True,
    "cors_allowed_origins": ["https://app.example.com"],
    "signature_version": "s3v4",
}


class TestS3R2PresignedShieldMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_policy(VULN)}, {f"OBJM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "s3_r2_presigned_shield_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_key(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "s3_r2_presigned_shield_mini.py"), "--check-key", "tenants/acme", "tenants/acme/doc.pdf"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["safe"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"OBJM{i:03d}"
        setattr(TestS3R2PresignedShieldMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_policy(VULN)}))
        setattr(TestS3R2PresignedShieldMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_policy(HARD)}))
    for i in range(1, 51):
        setattr(TestS3R2PresignedShieldMini, f"test_safe_key_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_safe_tenant_key(f"tenants/t{n}", f"tenants/t{n}/file_{n}.pdf")))
    for i in range(1, 51):
        setattr(TestS3R2PresignedShieldMini, f"test_traversal_block_{i:02d}", lambda self, n=i: self.assertFalse(mod.is_safe_tenant_key(f"tenants/t{n}", f"tenants/t{n}/../other_{n}.pdf")))
    for i in range(1, 46):
        setattr(TestS3R2PresignedShieldMini, f"test_ttl_block_{i:02d}", lambda self, n=i: self.assertFalse(mod.is_valid_put_ttl(900 + n * 30)))


_gen()

if __name__ == "__main__":
    unittest.main()
