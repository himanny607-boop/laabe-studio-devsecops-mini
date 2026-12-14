#!/usr/bin/env python3
"""Unit tests for tripwire-ls293-pgbouncer-replica-scale-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import pgbouncer_replica_scale_mini as cli

VULN = {'tx_pool_mode_enforced': False, 'max_idle_in_tx_sec': 70.0, 'max_statement_timeout_sec': 130.0, 'max_replica_lag_ms': 2010.0, 'pool_to_vcpu_bounded': False, 'bi_offloaded_to_replica': False, 'max_ddl_lock_timeout_sec': 30.0, 'tls_scram_auth_enforced': False}
HARD = {'tx_pool_mode_enforced': True, 'max_idle_in_tx_sec': 7.5, 'max_statement_timeout_sec': 15.0, 'max_replica_lag_ms': 250.0, 'pool_to_vcpu_bounded': True, 'bi_offloaded_to_replica': True, 'max_ddl_lock_timeout_sec': 2.5, 'tls_scram_auth_enforced': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"DBPGM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'pgbouncer_replica_scale_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'pgbouncer_replica_scale_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-db-scale', 'PGBOUNCER_TX_POOL_STRICT', '3200', '68.0', '2400.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"DBPGM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('PGBOUNCER_TX_POOL_STRICT', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
