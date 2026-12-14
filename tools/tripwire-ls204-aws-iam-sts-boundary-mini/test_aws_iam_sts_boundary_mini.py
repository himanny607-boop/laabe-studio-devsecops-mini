#!/usr/bin/env python3
"""Unit tests for AWS IAM & STS Boundary Mini (166 PASS · LS-204 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import aws_iam_sts_boundary_mini as mod

VULN = {
    "allowed_actions": ["*", "iam:PassRole"],
    "trust_principal": "*",
    "cross_account": True,
    "external_id_required": False,
    "passrole_scoped": False,
    "root_access_keys_active": True,
    "root_hardware_mfa": False,
    "permissions_boundary_arn": "",
    "max_session_duration_sec": 43200,
    "human_assumable": True,
    "mfa_required": False,
}

HARD = {
    "allowed_actions": ["s3:GetObject", "iam:PassRole"],
    "trust_principal": "arn:aws:iam::222233334444:role/ci",
    "cross_account": True,
    "external_id_required": True,
    "passrole_scoped": True,
    "root_access_keys_active": False,
    "root_hardware_mfa": True,
    "permissions_boundary_arn": "arn:aws:iam::111122223333:policy/Boundary",
    "max_session_duration_sec": 1800,
    "human_assumable": True,
    "mfa_required": True,
}


class TestAwsIamStsBoundaryMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_policy(VULN)}, {f"IAMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "aws_iam_sts_boundary_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_boundary(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "aws_iam_sts_boundary_mini.py"), "--check-boundary", "s3:GetObject", "s3:GetObject,kms:Decrypt"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["allowed"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"IAMM{i:03d}"
        setattr(TestAwsIamStsBoundaryMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_policy(VULN)}))
        setattr(TestAwsIamStsBoundaryMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_policy(HARD)}))
    for i in range(1, 51):
        act = f"s3:Op{i:02d}"
        setattr(TestAwsIamStsBoundaryMini, f"test_boundary_allow_{i:02d}", lambda self, a=act: self.assertTrue(mod.is_action_within_boundary(a, [a, "kms:Decrypt"])))
    for i in range(1, 51):
        act = f"iam:Esc{i:02d}"
        setattr(TestAwsIamStsBoundaryMini, f"test_boundary_block_{i:02d}", lambda self, a=act: self.assertFalse(mod.is_action_within_boundary(a, ["s3:GetObject"])))
    for i in range(1, 46):
        acct = f"{100000000000 + i}"
        setattr(TestAwsIamStsBoundaryMini, f"test_valid_acct_{i:02d}", lambda self, a=acct: self.assertTrue(mod.is_valid_account_id(a)))


_gen()

if __name__ == "__main__":
    unittest.main()
