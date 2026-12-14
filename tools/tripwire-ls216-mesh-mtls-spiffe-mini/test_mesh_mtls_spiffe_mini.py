#!/usr/bin/env python3
"""Unit tests for Service Mesh mTLS & SPIFFE/SPIRE Mini (172 PASS · LS-216 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import mesh_mtls_spiffe_mini as mod

VULN = {
    "mtls_mode": "PERMISSIVE",
    "spiffe_id": "http://invalid",
    "svid_ttl_hours": 168,
    "min_tls_version": "1.2",
    "root_ca_backend": "plaintext-secret",
    "ca_overlap_pct": 5,
    "wildcard_principals": True,
    "envoy_admin_bind": "0.0.0.0",
    "xfcc_sanitized": False,
}

HARD = {
    "mtls_mode": "STRICT",
    "spiffe_id": "spiffe://prod.laabe.internal/ns/pay/sa/api",
    "svid_ttl_hours": 4,
    "min_tls_version": "1.3",
    "root_ca_backend": "aws-pca",
    "ca_overlap_pct": 25,
    "wildcard_principals": False,
    "envoy_admin_bind": "127.0.0.1",
    "xfcc_sanitized": True,
}


class TestMeshMtlsSpiffeMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_mesh_policy(VULN)}, {f"MSHM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_mesh_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "mesh_mtls_spiffe_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_spiffe_ok_and_block(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "mesh_mtls_spiffe_mini.py"), "--check-spiffe", "spiffe://prod.local/ns/a/sa/b", "4"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["valid"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "mesh_mtls_spiffe_mini.py"), "--check-spiffe", "http://bad", "72"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"MSHM{i:03d}"
        setattr(TestMeshMtlsSpiffeMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_mesh_policy(VULN)}))
        setattr(TestMeshMtlsSpiffeMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_mesh_policy(HARD)}))
    for i in range(1, 52):
        sid = f"spiffe://mesh{i}.internal/ns/svc/sa/app-{i}"
        setattr(TestMeshMtlsSpiffeMini, f"test_spiffe_ok_{i:02d}", lambda self, s=sid, h=(i % 24) + 1: self.assertTrue(mod.is_spiffe_valid(s, float(h))))
    for i in range(1, 51):
        setattr(TestMeshMtlsSpiffeMini, f"test_spiffe_bad_{i:02d}", lambda self, h=25 + i: self.assertFalse(mod.is_spiffe_valid("spiffe://mesh.internal/ns/a/sa/b", float(h))))
    for i in range(1, 51):
        setattr(TestMeshMtlsSpiffeMini, f"test_overlap_ok_{i:02d}", lambda self, ov=144 + i: self.assertTrue(mod.is_rotation_overlap_safe(720.0, float(ov), True)))


_gen()

if __name__ == "__main__":
    unittest.main()
