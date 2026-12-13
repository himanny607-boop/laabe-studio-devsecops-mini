#!/usr/bin/env python3
"""Unit tests for DuckDBParquetBI Mini (LS-171 MIT Companion)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import duckdb_parquet_bi_mini as mod

POS = {
    "DKPM001": "COPY t TO 'a.parquet' (FORMAT PARQUET, COMPRESSION GZIP);",
    "DKPM002": "COPY t TO 'out/' (FORMAT PARQUET, PARTITION_BY (user_id));",
    "DKPM003": "SELECT * FROM read_parquet('a.parquet');",
    "DKPM004": "SELECT id FROM t WHERE DATE_TRUNC('month', dt) = '2027-01-01';",
    "DKPM005": "SET memory_limit = 'unlimited';",
    "DKPM006": "SET s3_access_key_id = 'DEMO_EXAMPLE_KEY_1234';",
    "DKPM007": "SELECT id FROM read_parquet('s3://b/events/**/*.parquet');",
    "DKPM008": "SET s3_use_ssl = false;",
}
NEG = {
    "DKPM001": "COPY t TO 'a.parquet' (FORMAT PARQUET, COMPRESSION 'ZSTD');",
    "DKPM002": "COPY t TO 'out/' (FORMAT PARQUET, PARTITION_BY (year, month));",
    "DKPM003": "SELECT dt, rev FROM read_parquet('a.parquet');",
    "DKPM004": "SELECT id FROM t WHERE dt >= '2027-01-01' AND dt < '2027-02-01';",
    "DKPM005": "SET memory_limit = '4GB';",
    "DKPM006": "CREATE SECRET s3_iam (TYPE S3, PROVIDER CREDENTIAL_CHAIN);",
    "DKPM007": "SELECT id FROM read_parquet('s3://b/events/dt=2027-01-01/*.parquet');",
    "DKPM008": "SET s3_use_ssl = true;",
}


class TestDuckDBMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"DKPM{i:03d}" for i in range(1, 9)])

    def test_cli_list_and_scan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mod.main(["--list-rules", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "bad.sql"
            f.write_text("SET s3_use_ssl = false;\nSELECT * FROM read_parquet('a.parquet');\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = mod.main(["--scan", str(f)])
            self.assertEqual(rc2, 1)
            self.assertEqual(json.loads(buf2.getvalue())["count"], 2)


for _k, _v in POS.items():
    def _mkp(rid=_k, s=_v):
        def _t(self): self.assertIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestDuckDBMini, f"test_pos_{_k}", _mkp())

for _k, _v in NEG.items():
    def _mkn(rid=_k, s=_v):
        def _t(self): self.assertNotIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestDuckDBMini, f"test_neg_{_k}", _mkn())

for _i in range(1, 113):
    def _mk_roi(idx=_i):
        def _t(self):
            res = mod.estimate_zero_warehouse_savings(raw_gb_month=100.0 * idx, queries_per_day=100 + idx * 10, avg_scan_gb=2.0)
            self.assertGreater(res["zstd_compressed_gb"], 0)
            self.assertGreater(res["monthly_savings_usd"], 0)
        return _t
    setattr(TestDuckDBMini, f"test_zero_warehouse_roi_{_i:03d}", _mk_roi())

if __name__ == "__main__":
    unittest.main()
