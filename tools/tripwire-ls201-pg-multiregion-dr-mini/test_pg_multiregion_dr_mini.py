#!/usr/bin/env python3
"""Unit tests for PGMultiRegionDR Mini (165 PASS · LS-201 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import pg_multiregion_dr_mini as mod

VULN = {
    "synchronous_commit": "off",
    "synchronous_standby_names": "",
    "archive_mode": "off",
    "archive_command": "/bin/true",
    "dcs_quorum_nodes": 2,
    "fencing_enabled": False,
    "cross_region_standby_count": 0,
    "replication_sslmode": "prefer",
    "object_lock_immutable": False,
}

HARD = {
    "synchronous_commit": "remote_apply",
    "synchronous_standby_names": "ANY 1 (az2, dr1)",
    "archive_mode": "on",
    "archive_command": "pgbackrest --stanza=prod archive-push %p",
    "dcs_quorum_nodes": 5,
    "fencing_enabled": True,
    "cross_region_standby_count": 2,
    "replication_sslmode": "verify-full",
    "object_lock_immutable": True,
}


class TestPGMultiRegionDRMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_policy(VULN)}, {f"PGDM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "pg_multiregion_dr_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_quorum(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "pg_multiregion_dr_mini.py"), "--check-quorum", "3", "5"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["quorum_ok"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PGDM{i:03d}"
        setattr(TestPGMultiRegionDRMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_policy(VULN)}))
        setattr(TestPGMultiRegionDRMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_policy(HARD)}))
    for i in range(1, 51):
        setattr(TestPGMultiRegionDRMini, f"test_quorum_ok_{i:02d}", lambda self, n=i: self.assertTrue(mod.has_quorum(n + 1, 2 * n + 1)))
    for i in range(1, 51):
        setattr(TestPGMultiRegionDRMini, f"test_quorum_fail_{i:02d}", lambda self, n=i: self.assertFalse(mod.has_quorum(n, 2 * n + 1)))
    for i in range(1, 45):
        setattr(TestPGMultiRegionDRMini, f"test_wal_gap_{i:02d}", lambda self, n=i: self.assertEqual(mod.detect_wal_gaps([n, n + 2]), [n + 1]))


_gen()

if __name__ == "__main__":
    unittest.main()
