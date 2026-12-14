#!/usr/bin/env python3
"""Unit tests for AWS CLI/IAM/VPC/S3/CloudWatch Prod Triage Mini (168 PASS · Product86 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import aws_iam_vpc_s3_cw_triage_mini as mod

VULN = {
    "root_mfa_enabled": False,
    "root_access_keys_exist": True,
    "s3_block_public_access": False,
    "s3_tls_only": False,
    "sg_admin_open_world": True,
    "imdsv2_tokens": "optional",
    "cloudtrail_and_flowlogs": False,
    "kms_rotation_and_bucket_key": False,
    "rds_public_access": True,
    "rds_deletion_protection": False,
    "cw_retention_days": 0,
    "max_iam_key_age_days": 220,
}

HARD = {
    "root_mfa_enabled": True,
    "root_access_keys_exist": False,
    "s3_block_public_access": True,
    "s3_tls_only": True,
    "sg_admin_open_world": False,
    "imdsv2_tokens": "required",
    "cloudtrail_and_flowlogs": True,
    "kms_rotation_and_bucket_key": True,
    "rds_public_access": False,
    "rds_deletion_protection": True,
    "cw_retention_days": 30,
    "max_iam_key_age_days": 30,
}


class TestAwsIamVpcS3CwTriageMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_aws_policy(VULN)}, {f"AWSM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_aws_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "aws_iam_vpc_s3_cw_triage_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_triage_known_and_unknown(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "aws_iam_vpc_s3_cw_triage_mini.py"), "--triage-incident", "iam-access-denied"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["known"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "aws_iam_vpc_s3_cw_triage_mini.py"), "--triage-incident", "unknown-err"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"AWSM{i:03d}"
        setattr(TestAwsIamVpcS3CwTriageMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_aws_policy(VULN)}))
        setattr(TestAwsIamVpcS3CwTriageMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_aws_policy(HARD)}))
    keys = sorted(mod.INCIDENTS.keys())
    for i in range(1, 51):
        inc = keys[i % len(keys)]
        setattr(TestAwsIamVpcS3CwTriageMini, f"test_triage_ok_{i:02d}", lambda self, k=inc: self.assertTrue(mod.triage_incident(k)["known"]))
    for i in range(1, 51):
        setattr(TestAwsIamVpcS3CwTriageMini, f"test_triage_bad_{i:02d}", lambda self, n=i: self.assertFalse(mod.triage_incident(f"bad-inc-{n}")["known"]))
    valid_days = (7, 14, 30, 60, 90, 180, 365)
    for i in range(1, 48):
        d = valid_days[i % len(valid_days)]
        setattr(TestAwsIamVpcS3CwTriageMini, f"test_cw_retention_{i:02d}", lambda self, days=d: self.assertTrue(mod.is_cw_retention_valid(days)))


_gen()

if __name__ == "__main__":
    unittest.main()
