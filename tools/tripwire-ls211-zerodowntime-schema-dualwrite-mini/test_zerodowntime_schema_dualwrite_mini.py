#!/usr/bin/env python3
"""Unit tests for Zero-Downtime DB Schema Migration & Dual-Write Mini (168 PASS · LS-211 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import zerodowntime_schema_dualwrite_mini as mod

VULN = {
    "lock_timeout_ms": 0,
    "statement_timeout_ms": 0,
    "concurrent_index_only": False,
    "destructive_or_rewrite_ddl": True,
    "dual_write_parity_enabled": False,
    "mismatch_rate": 0.05,
    "not_valid_then_validate": False,
    "backfill_batch_size": 50000,
    "replica_lag_ms": 9000,
    "auto_rollback_verified": False,
}

HARD = {
    "lock_timeout_ms": 2000,
    "statement_timeout_ms": 15000,
    "concurrent_index_only": True,
    "destructive_or_rewrite_ddl": False,
    "dual_write_parity_enabled": True,
    "mismatch_rate": 0.0,
    "not_valid_then_validate": True,
    "backfill_batch_size": 2500,
    "replica_lag_ms": 400,
    "auto_rollback_verified": True,
}


class TestZeroDowntimeSchemaDualWriteMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_migration_policy(VULN)}, {f"ZDMM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_migration_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "zerodowntime_schema_dualwrite_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_ddl_ok_and_block(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "zerodowntime_schema_dualwrite_mini.py"), "--check-ddl", "ADD_COLUMN_NULLABLE", "2000"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["safe"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "zerodowntime_schema_dualwrite_mini.py"), "--check-ddl", "ALTER_COLUMN_TYPE", "2000"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"ZDMM{i:03d}"
        setattr(TestZeroDowntimeSchemaDualWriteMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_migration_policy(VULN)}))
        setattr(TestZeroDowntimeSchemaDualWriteMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_migration_policy(HARD)}))
    for i in range(1, 51):
        setattr(TestZeroDowntimeSchemaDualWriteMini, f"test_ddl_safe_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_ddl_safe("ADD_COLUMN_NULLABLE", 100 + n * 50)))
    for i in range(1, 51):
        op = ("DROP_COLUMN", "ALTER_COLUMN_TYPE", "CREATE_INDEX_BLOCKING", "TRUNCATE_TABLE")[i % 4]
        setattr(TestZeroDowntimeSchemaDualWriteMini, f"test_ddl_block_{i:02d}", lambda self, o=op: self.assertFalse(mod.is_ddl_safe(o, 2000)))
    for i in range(1, 48):
        setattr(TestZeroDowntimeSchemaDualWriteMini, f"test_dw_ready_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_dualwrite_ready(10000 + n * 500, 0)))


_gen()

if __name__ == "__main__":
    unittest.main()
