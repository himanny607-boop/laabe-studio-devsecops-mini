#!/usr/bin/env python3
"""Unit tests for tripwire-ls300-cloud-k8s-finops-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import cloud_k8s_finops_mini as cli

VULN = {'focus_schema_normalized': False, 'cost_allocation_tag_100pct': False, 'min_k8s_cpu_utilization_pct': 17.0, 'max_pod_request_waste_ratio': 15.6, 'min_commitment_coverage_pct': 18.0, 'orphan_storage_reaped': False, 'max_gpu_idle_minutes': 70.0, 'nonprod_offhours_shutdown_on': False}
HARD = {'focus_schema_normalized': True, 'cost_allocation_tag_100pct': True, 'min_k8s_cpu_utilization_pct': 102.0, 'max_pod_request_waste_ratio': 0.7, 'min_commitment_coverage_pct': 108.0, 'orphan_storage_reaped': True, 'max_gpu_idle_minutes': 7.5, 'nonprod_offhours_shutdown_on': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"CFINM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'cloud_k8s_finops_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'cloud_k8s_finops_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-finops-master', 'EKS_KARPENTER_SPOT_CONSOLIDATE', '240000.0', '180.0', '34.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"CFINM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('EKS_KARPENTER_SPOT_CONSOLIDATE', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
