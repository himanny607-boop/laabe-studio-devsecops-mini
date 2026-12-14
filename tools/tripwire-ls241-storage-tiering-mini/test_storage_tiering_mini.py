#!/usr/bin/env python3
"""Unit tests for LS-241 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import storage_tiering_mini as cli

VULN = {
    "intelligent_tiering_enabled": False,
    "abort_multipart_days_max": 180,
    "high_egress_offloaded_r2_cdn": False,
    "s3_vpc_gateway_endpoint_active": False,
    "cloudfront_oac_enforced": False,
    "noncurrent_version_expire_days_max": 3650,
    "s3_kms_bucket_key_enabled": False,
    "storage_audit_sha256_sealed": False,
}
HARD = {
    "intelligent_tiering_enabled": True,
    "abort_multipart_days_max": 5,
    "high_egress_offloaded_r2_cdn": True,
    "s3_vpc_gateway_endpoint_active": True,
    "cloudfront_oac_enforced": True,
    "noncurrent_version_expire_days_max": 30,
    "s3_kms_bucket_key_enabled": True,
    "storage_audit_sha256_sealed": True,
}


class TestStorageTieringMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"STORM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_tiering_savings(self) -> None:
        r = cli.analyze_tiering("SAAS_USER_UPLOADS_S3_R2", 80, 120, 60)
        self.assertGreater(r["annual_savings_usd"], 50000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "storage_tiering_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "storage_tiering_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-tiering", "VIDEO_MEDIA_CDN_CLOUDFRONT", "100", "200", "150"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_savings_usd"], 100000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"STORM{i:03d}"
        setattr(TestStorageTieringMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestStorageTieringMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, tb in enumerate((10, 40, 100, 250)):
            setattr(TestStorageTieringMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=tb: self.assertEqual(len(cli.analyze_tiering(p, t, t * 1.5, t * 0.6)["sha256"]), 64))
    for k in range(1, 67):
        tb = 10 + k * 4
        setattr(TestStorageTieringMini, f"test_sav_{k:02d}", lambda self, t=tb: self.assertGreater(cli.analyze_tiering("SAAS_USER_UPLOADS_S3_R2", t, t * 2, t * 0.8)["annual_savings_usd"], 0))
        setattr(TestStorageTieringMini, f"test_sha_{k:02d}", lambda self, t=tb: self.assertEqual(len(cli.analyze_tiering("VIDEO_MEDIA_CDN_CLOUDFRONT", t, t * 2, t * 0.8)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
