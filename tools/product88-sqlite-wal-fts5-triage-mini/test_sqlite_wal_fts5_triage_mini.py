#!/usr/bin/env python3
"""Unit tests for SQLite WAL/PRAGMA/FTS5 Prod Triage Mini (172 PASS · Product88 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import sqlite_wal_fts5_triage_mini as mod

VULN = {
    "journal_mode": "delete",
    "synchronous": "off",
    "busy_timeout_ms": 0,
    "foreign_keys_on": False,
    "trusted_schema_on": True,
    "begin_immediate": False,
    "storage_type": "nfs",
    "wal_size_mb": 1024,
    "online_backup": False,
    "fts5_sanitized": False,
    "pragma_optimize": False,
}

HARD = {
    "journal_mode": "wal",
    "synchronous": "normal",
    "busy_timeout_ms": 5000,
    "foreign_keys_on": True,
    "trusted_schema_on": False,
    "begin_immediate": True,
    "storage_type": "local_nvme",
    "wal_size_mb": 24,
    "online_backup": True,
    "fts5_sanitized": True,
    "pragma_optimize": True,
}


class TestSqliteWalFts5TriageMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_sqlite_posture(VULN)}, {f"SQLM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_sqlite_posture(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "sqlite_wal_fts5_triage_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_triage_incident(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "sqlite_wal_fts5_triage_mini.py"), "--triage-incident", "database-is-locked"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["found"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "sqlite_wal_fts5_triage_mini.py"), "--triage-incident", "nonexistent"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"SQLM{i:03d}"
        setattr(TestSqliteWalFts5TriageMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_sqlite_posture(VULN)}))
        setattr(TestSqliteWalFts5TriageMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_sqlite_posture(HARD)}))
    for i in range(1, 52):
        setattr(TestSqliteWalFts5TriageMini, f"test_busy_ok_{i:02d}", lambda self, ms=3000 + i * 100: self.assertTrue(mod.is_busy_timeout_safe(ms, True)))
    for i in range(1, 51):
        setattr(TestSqliteWalFts5TriageMini, f"test_busy_bad_{i:02d}", lambda self, ms=i * 50: self.assertFalse(mod.is_busy_timeout_safe(ms, True)))
    incs = ("database-is-locked", "wal-bloat", "fts5-slow-query", "db-corrupt")
    for i in range(1, 51):
        inc = incs[i % len(incs)]
        setattr(TestSqliteWalFts5TriageMini, f"test_triage_inc_{i:02d}", lambda self, k=inc: self.assertTrue(mod.triage_incident(k)["found"]))


_gen()

if __name__ == "__main__":
    unittest.main()
