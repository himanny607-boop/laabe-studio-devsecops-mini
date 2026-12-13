#!/usr/bin/env python3
"""Unit tests for PG18IndexPgBouncer Mini (LS-172 MIT Companion — 132 PASS)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import pg18_index_pgbouncer_mini as mod

POS = {
    "PGIM001": "CREATE INDEX idx_a ON orders (user_id);",
    "PGIM002": "CREATE TABLE t (id UUID DEFAULT gen_random_uuid());",
    "PGIM003": "SELECT id FROM docs WHERE body ILIKE '%slow%';",
    "PGIM004": "VACUUM FULL orders;",
    "PGIM005": "pool_mode = session",
    "PGIM006": "auth_type = md5",
    "PGIM007": "query_wait_timeout = 0",
    "PGIM008": "postgresql://app@db:5432/prod?sslmode=disable",
}
NEG = {
    "PGIM001": "CREATE INDEX CONCURRENTLY idx_a ON orders (user_id);",
    "PGIM002": "CREATE TABLE t (id UUID DEFAULT uuidv7());",
    "PGIM003": "SELECT id FROM docs WHERE body LIKE 'fast%';",
    "PGIM004": "VACUUM (ANALYZE) orders;",
    "PGIM005": "pool_mode = transaction",
    "PGIM006": "auth_type = scram-sha-256",
    "PGIM007": "query_wait_timeout = 30",
    "PGIM008": "postgresql://app@db:5432/prod?sslmode=verify-full",
}


class TestPG18Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"PGIM{i:03d}" for i in range(1, 9)])

    def test_cli_list_and_scan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(mod.main(["--list-rules", "--json"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "bad.sql"
            f.write_text("CREATE INDEX x ON t(a);\nVACUUM FULL t;\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                self.assertEqual(mod.main(["--scan", str(f)]), 1)
            self.assertEqual(json.loads(buf2.getvalue())["count"], 2)

    def test_tune_pool_invalid_raises(self) -> None:
        with self.assertRaises(ValueError):
            mod.tune_pool_mini(0, 16, 100)

    def test_clean_file_zero_findings(self) -> None:
        self.assertEqual(mod.scan_text("CREATE INDEX CONCURRENTLY idx_ok ON t (id);\npool_mode = transaction\n"), [])


for _k, _v in POS.items():
    def _mkp(rid=_k, s=_v):
        def _t(self): self.assertIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestPG18Mini, f"test_pos_{_k}", _mkp())

for _k, _v in NEG.items():
    def _mkn(rid=_k, s=_v):
        def _t(self): self.assertNotIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestPG18Mini, f"test_neg_{_k}", _mkn())

for _i in range(1, 57):
    def _mk_pool(idx=_i):
        def _t(self):
            res = mod.tune_pool_mini(2 + (idx % 32), float(8 + idx * 2), 150 + idx * 40)
            self.assertEqual(res["pool_mode"], "transaction")
            self.assertGreaterEqual(res["pg_max_connections"], res["default_pool_size"] + res["reserve_pool_size"] + 25)
        return _t
    setattr(TestPG18Mini, f"test_pool_valid_case_{_i:02d}", _mk_pool())

for _j in range(1, 57):
    def _mk_combo(idx=_j):
        def _t(self):
            txt = f"CREATE INDEX idx_{idx} ON t_{idx} (col);\nauth_type = md5\n"
            ids = {f["rule_id"] for f in mod.scan_text(txt)}
            self.assertEqual(ids, {"PGIM001", "PGIM006"})
        return _t
    setattr(TestPG18Mini, f"test_combo_audit_case_{_j:02d}", _mk_combo())


if __name__ == "__main__":
    unittest.main()
