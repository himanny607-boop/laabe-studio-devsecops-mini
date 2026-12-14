#!/usr/bin/env python3
"""Unit tests for tripwire-ls299-multitenant-sla-shield-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import multitenant_sla_shield_mini as cli

VULN = {'weighted_fair_queue_enabled': False, 'per_tenant_rate_limit_on': False, 'max_single_tenant_worker_pct': 90.0, 'interactive_bulk_lanes_split': False, 'max_db_statement_timeout_ms': 20010.0, 'max_tenant_db_pool_pct': 70.0, 'tenant_cache_isolated': False, 'max_p99_latency_sla_ms': 1010.0}
HARD = {'weighted_fair_queue_enabled': True, 'per_tenant_rate_limit_on': True, 'max_single_tenant_worker_pct': 10.0, 'interactive_bulk_lanes_split': True, 'max_db_statement_timeout_ms': 2500.0, 'max_tenant_db_pool_pct': 7.5, 'tenant_cache_isolated': True, 'max_p99_latency_sla_ms': 125.0}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"MTNNM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'multitenant_sla_shield_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'multitenant_sla_shield_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-tenant-sla', 'WEIGHTED_FAIR_QUEUE_DRR_WORKERS', '64.0', '18.0', '420.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"MTNNM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('WEIGHTED_FAIR_QUEUE_DRR_WORKERS', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
