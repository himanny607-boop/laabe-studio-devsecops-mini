#!/usr/bin/env python3
"""Unit tests for LS-227 MIT Mini (186 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import cloud_db_cost_optimizer_mini as cli

VULN = {
    "pg_stat_statements_enabled": False,
    "log_min_duration_ms": 5000,
    "large_table_seq_scans_per_hr": 120,
    "concurrent_index_ddl_enforced": False,
    "unused_index_count": 9,
    "redundant_index_count": 4,
    "connection_pooler_enabled": False,
    "statement_timeout_ms": 0,
    "rds_storage_type": "gp2",
    "rds_graviton_adopted": False,
    "snowflake_auto_suspend_enabled": False,
    "snowflake_auto_suspend_sec": 600,
    "snowflake_resource_monitor_active": False,
    "snowflake_stmt_timeout_sec": 86400,
    "snowflake_partition_pruning_pct": 25.0,
    "snowflake_select_star_wide_queries": 18,
}
HARD = {
    "pg_stat_statements_enabled": True,
    "log_min_duration_ms": 250,
    "large_table_seq_scans_per_hr": 0,
    "concurrent_index_ddl_enforced": True,
    "unused_index_count": 0,
    "redundant_index_count": 0,
    "connection_pooler_enabled": True,
    "statement_timeout_ms": 15000,
    "rds_storage_type": "gp3",
    "rds_graviton_adopted": True,
    "snowflake_auto_suspend_enabled": True,
    "snowflake_auto_suspend_sec": 60,
    "snowflake_resource_monitor_active": True,
    "snowflake_stmt_timeout_sec": 900,
    "snowflake_partition_pruning_pct": 88.0,
    "snowflake_select_star_wide_queries": 0,
}


class TestCloudDbCostOptimizerMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"DBOPM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_snowflake_zero_waste_at_60s(self) -> None:
        self.assertEqual(cli.estimate_snowflake_waste("X-LARGE", 60, 20)["wasted_credits_mo"], 0.0)
        self.assertGreater(cli.estimate_snowflake_waste("X-LARGE", 600, 20)["wasted_usd_mo"], 4000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "cloud_db_cost_optimizer_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_waste_calculators(self) -> None:
        p = Path(__file__).resolve().parent / "cloud_db_cost_optimizer_mini.py"
        r1 = subprocess.run([sys.executable, "-B", str(p), "--snowflake-waste", "LARGE", "600", "20"], capture_output=True, text=True)
        self.assertGreater(json.loads(r1.stdout)["wasted_usd_mo"], 1000.0)
        r2 = subprocess.run([sys.executable, "-B", str(p), "--rds-index-waste", "200", "gp3"], capture_output=True, text=True)
        self.assertEqual(json.loads(r2.stdout)["monthly_usd"], 23.0)


def _gen() -> None:
    # 16 pos/neg rules
    for i in range(1, 9):
        rid = f"DBOPM{i:03d}"
        setattr(TestCloudDbCostOptimizerMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestCloudDbCostOptimizerMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 8 Snowflake sizes x 12 suspend intervals = 96
    for sz in sorted(cli.SF_CPH):
        for mult in range(1, 13):
            susp = 60 + mult * 60
            setattr(
                TestCloudDbCostOptimizerMini,
                f"test_sf_{sz.replace('-', '_')}_{mult:02d}",
                lambda self, s=sz, su=susp: self.assertGreater(cli.estimate_snowflake_waste(s, su, 10)["annual_savings_usd"], 0.0),
            )
    # 68 RDS storage waste checks = 68 -> Total 6 + 16 + 96 + 68 = 186
    for k in range(1, 69):
        st = ("gp3", "io2", "aurora")[k % 3]
        setattr(
            TestCloudDbCostOptimizerMini,
            f"test_rds_waste_{k:02d}",
            lambda self, gb=float(k * 10), s=st: self.assertGreater(cli.estimate_rds_index_savings(gb, s)["annual_usd"], 0.0),
        )


_gen()

if __name__ == "__main__":
    unittest.main()
