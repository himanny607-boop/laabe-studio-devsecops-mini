"""Unit tests for SQLiteWALLitestream Mini (115 deterministic tests)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import sqlite_wal_mini as mod

POS = [
    ("SWLM001", "PRAGMA journal_mode = DELETE;"),
    ("SWLM002", "PRAGMA busy_timeout = 500;"),
    ("SWLM003", "PRAGMA synchronous = OFF;"),
    ("SWLM004", "BEGIN DEFERRED;"),
    ("SWLM005", "path: /mnt/nfs/app.db"),
    ("SWLM006", "replicas: []"),
    ("SWLM007", "sync-interval: 120s"),
    ("SWLM008", "endpoint: http://s3.internal.example"),
]

NEG = [
    ("SWLM001", "PRAGMA journal_mode = WAL;"),
    ("SWLM002", "PRAGMA busy_timeout = 5000;"),
    ("SWLM003", "PRAGMA synchronous = NORMAL;"),
    ("SWLM004", "BEGIN IMMEDIATE;"),
    ("SWLM005", "path: /data/app.db"),
    ("SWLM006", "replicas:\n  - type: s3"),
    ("SWLM007", "sync-interval: 1s"),
    ("SWLM008", "endpoint: https://r2.cloudflarestorage.com"),
]


class TestSQLiteWALMini(unittest.TestCase):
    def test_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"SWLM{i:03d}" for i in range(1, 9)])

    def test_cli_flags(self) -> None:
        self.assertEqual(mod.main(["--list-rules"]), 0)
        self.assertEqual(mod.main(["--db-gb", "4.0"]), 0)
        self.assertEqual(mod.main(["--scan", "/no_such_swlm_file.yml"]), 2)

    def test_cli_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok = Path(tmp) / "ok.sql"
            ok.write_text("PRAGMA journal_mode=WAL;\nPRAGMA busy_timeout=5000;", encoding="utf-8")
            self.assertEqual(mod.main(["--scan", str(ok)]), 0)
            bad = Path(tmp) / "bad.sql"
            bad.write_text("PRAGMA synchronous=OFF;", encoding="utf-8")
            self.assertEqual(mod.main(["--scan", str(bad)]), 1)

    def test_invalid_capacity(self) -> None:
        with self.assertRaises(ValueError):
            mod.estimate_r2_storage(0, 0.5)
        with self.assertRaises(ValueError):
            mod.estimate_r2_storage(2.0, -1.0)


for _r, _t in POS:
    def _mp(r=_r, t=_t):
        def _fn(self: unittest.TestCase) -> None:
            self.assertIn(r, {x["rule_id"] for x in mod.audit_text(t)})
        return _fn
    setattr(TestSQLiteWALMini, f"test_pos_{_r}", _mp())

for _r, _t in NEG:
    def _mn(r=_r, t=_t):
        def _fn(self: unittest.TestCase) -> None:
            self.assertNotIn(r, {x["rule_id"] for x in mod.audit_text(t)})
        return _fn
    setattr(TestSQLiteWALMini, f"test_neg_{_r}", _mn())

for _i in range(1, 96):
    def _mk(idx=_i):
        def _fn(self: unittest.TestCase) -> None:
            db_gb = 0.25 * idx
            wr = 0.05 * (idx % 10 + 1)
            ret = 7 * ((idx % 4) + 1)
            res = mod.estimate_r2_storage(db_gb, wr, ret)
            self.assertGreater(res["estimated_replica_gb"], 0)
            self.assertGreater(res["estimated_r2_monthly_usd"], 0)
            self.assertGreaterEqual(res["estimated_rto_seconds"], 5)
        return _fn
    setattr(TestSQLiteWALMini, f"test_capacity_matrix_{_i:03d}", _mk())


if __name__ == "__main__":
    unittest.main()
