#!/usr/bin/env python3
"""Unit tests for PGExplainVacuumLockTriage Mini (165 PASS)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import pg_explain_vacuum_lock_triage_mini as mod

VULN = """autovacuum = off
xid_age_pct = 72.0
lock_timeout = 0
statement_timeout = 0
idle_in_transaction_session_timeout = 0
max_connections = 1200
pgbouncer_pool_mode = session
blocked_queries_count = 9
dead_tuple_ratio_pct = 31.5
log_lock_waits = off
track_io_timing = off
checkpoint_completion_target = 0.5
"""

HARD = """autovacuum = on
xid_age_pct = 11.2
lock_timeout = 2s
statement_timeout = 15s
idle_in_transaction_session_timeout = 30s
max_connections = 200
pgbouncer_pool_mode = transaction
blocked_queries_count = 0
dead_tuple_ratio_pct = 2.1
log_lock_waits = on
track_io_timing = on
checkpoint_completion_target = 0.9
"""


class TestPGExplainVacuumLockTriageMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_text(VULN)}, {f"PGTM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_text(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "pg_explain_vacuum_lock_triage_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_triage_xid(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "pg_explain_vacuum_lock_triage_mini.py"), "--triage-xid", "1650000000"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["status"], "CRITICAL")


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PGTM{i:03d}"
        setattr(TestPGExplainVacuumLockTriageMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_text(VULN)}))
        setattr(TestPGExplainVacuumLockTriageMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_text(HARD)}))
    for i in range(1, 51):
        setattr(TestPGExplainVacuumLockTriageMini, f"test_xid_healthy_{i:02d}", lambda self, n=i: self.assertEqual(mod.triage_xid(n * 10_000_000)["status"], "HEALTHY"))
    for i in range(1, 51):
        setattr(TestPGExplainVacuumLockTriageMini, f"test_xid_warning_{i:02d}", lambda self, n=i: self.assertEqual(mod.triage_xid(1_100_000_000 + n * 5_000_000)["status"], "WARNING"))
    for i in range(1, 45):
        setattr(TestPGExplainVacuumLockTriageMini, f"test_xid_critical_{i:02d}", lambda self, n=i: self.assertEqual(mod.triage_xid(1_550_000_000 + n * 5_000_000)["status"], "CRITICAL"))


_gen()

if __name__ == "__main__":
    unittest.main()
