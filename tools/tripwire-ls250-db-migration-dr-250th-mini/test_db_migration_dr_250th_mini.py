#!/usr/bin/env python3
"""Unit tests for tripwire-ls250-db-migration-dr-250th-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import db_migration_dr_250th_mini as cli

VULN = {'expand_contract_pattern': False, 'lock_timeout_ms_max': 8000.0, 'concurrent_index_only': False, 'fk_not_valid_split': False, 'rollback_verified_in_ci': False, 'rpo_minutes_max': 10.0, 'rto_minutes_max': 20.0, 'no_unguarded_destructive_ddl': False}
HARD = {'expand_contract_pattern': True, 'lock_timeout_ms_max': 1300.0, 'concurrent_index_only': True, 'fk_not_valid_split': True, 'rollback_verified_in_ci': True, 'rpo_minutes_max': 0.65, 'rto_minutes_max': 3.25, 'no_unguarded_destructive_ddl': True}


class TestDbMigrationDr250thMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"DBDRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_scenario('POSTGRES16_RDS_MULTI_AZ', 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "db_migration_dr_250th_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "db_migration_dr_250th_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-migration", *['POSTGRES16_RDS_MULTI_AZ', "50000", "3200", "85.5"]], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"DBDRM{i:03d}"
        setattr(TestDbMigrationDr250thMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestDbMigrationDr250thMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestDbMigrationDr250thMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_scenario(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 67):
        amt = 2000 + k * 500
        setattr(TestDbMigrationDr250thMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_scenario('POSTGRES16_RDS_MULTI_AZ', t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestDbMigrationDr250thMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_scenario('POSTGRES16_RDS_MULTI_AZ', t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
