#!/usr/bin/env python3
"""Unit tests for Terraform & OpenTofu Drift & StateLock Mini (168 PASS · LS-207 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import tf_opentofu_drift_lock_mini as mod

VULN = {
    "backend_type": "local",
    "locking_enabled": False,
    "state_encrypted": False,
    "unapproved_stateful_destroy": True,
    "auto_approve_without_plan": True,
    "uses_lock_false": True,
    "module_sources": ["git::ssh://git@internal/vpc.git?ref=main"],
    "plan_age_minutes": 60,
    "total_mutations": 40,
}

HARD = {
    "backend_type": "s3",
    "locking_enabled": True,
    "state_encrypted": True,
    "unapproved_stateful_destroy": False,
    "auto_approve_without_plan": False,
    "uses_lock_false": False,
    "module_sources": ["git::ssh://git@internal/vpc.git?ref=v2.4.1"],
    "plan_age_minutes": 5,
    "total_mutations": 4,
}


class TestTfOpenTofuDriftLockMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_tf_policy(VULN)}, {f"TFDM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_tf_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "tf_opentofu_drift_lock_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_plan_allow_and_block(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "tf_opentofu_drift_lock_mini.py"), "--check-plan", "aws_cloudwatch_metric_alarm", "update"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["safe"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "tf_opentofu_drift_lock_mini.py"), "--check-plan", "aws_db_instance", "destroy"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"TFDM{i:03d}"
        setattr(TestTfOpenTofuDriftLockMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_tf_policy(VULN)}))
        setattr(TestTfOpenTofuDriftLockMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_tf_policy(HARD)}))
    for i in range(1, 51):
        setattr(TestTfOpenTofuDriftLockMini, f"test_plan_safe_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_plan_action_safe(f"aws_alarm_{n}", "update")))
    for i in range(1, 51):
        rt = ("aws_db_instance", "aws_rds_cluster", "aws_s3_bucket", "aws_kms_key", "aws_vpc")[i % 5]
        act = ("delete", "replace", "destroy")[i % 3]
        setattr(TestTfOpenTofuDriftLockMini, f"test_plan_block_{i:02d}", lambda self, r=rt, a=act: self.assertFalse(mod.is_plan_action_safe(r, a, False)))
    for i in range(1, 48):
        setattr(TestTfOpenTofuDriftLockMini, f"test_lock_timeout_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_valid_lock_timeout(60 + n * 10)))


_gen()

if __name__ == "__main__":
    unittest.main()
