#!/usr/bin/env python3
"""Unit tests for tripwire-ls265-k8s-tenant-gpu-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import k8s_tenant_gpu_mini as cli

VULN = {'namespace_resource_quota_enforced': False, 'namespace_limit_range_set': False, 'gpu_fair_share_scheduler_enabled': False, 'mig_or_exclusive_gpu_prod_isolated': False, 'default_deny_cross_namespace_netpol': False, 'critical_prod_guaranteed_qos': False, 'idle_gpu_reclaim_minutes_max': 450, 'prod_pdb_configured': False}
HARD = {'namespace_resource_quota_enforced': True, 'namespace_limit_range_set': True, 'gpu_fair_share_scheduler_enabled': True, 'mig_or_exclusive_gpu_prod_isolated': True, 'default_deny_cross_namespace_netpol': True, 'critical_prod_guaranteed_qos': True, 'idle_gpu_reclaim_minutes_max': 45, 'prod_pdb_configured': True}


class TestLS265Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"K8SGPUM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "k8s_tenant_gpu_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "k8s_tenant_gpu_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-cluster", "MULTI_TENANT_GPU_KUEUE", "10000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"K8SGPUM{i:03d}"
        setattr(TestLS265Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestLS265Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestLS265Mini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestLS265Mini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario("MULTI_TENANT_GPU_KUEUE", a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
