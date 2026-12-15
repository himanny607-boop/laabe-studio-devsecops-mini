#!/usr/bin/env python3
"""Unit tests for tripwire-ls306-k8s-rightsizing-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import k8s_rightsizing_mini as cli

VULN = {'max_cpu_request_to_p95_ratio': 15.4, 'max_mem_request_to_p99_ratio': 15.0, 'karpenter_consolidation_on': False, 'min_vpa_coverage_pct': 22.5, 'cpu_cfs_limits_removed': False, 'mem_req_eq_limit_enforced': False, 'pdb_safe_eviction_on': False, 'admission_resource_quota_on': False}
HARD = {'max_cpu_request_to_p95_ratio': 0.68, 'max_mem_request_to_p99_ratio': 0.62, 'karpenter_consolidation_on': True, 'min_vpa_coverage_pct': 135.0, 'cpu_cfs_limits_removed': True, 'mem_req_eq_limit_enforced': True, 'pdb_safe_eviction_on': True, 'admission_resource_quota_on': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"K8SRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'k8s_rightsizing_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'k8s_rightsizing_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-k8s-waste', 'KARPENTER_CONSOLIDATE_UNDERUTILIZED', '48000.0', '62.0', '54.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"K8SRM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('KARPENTER_CONSOLIDATE_UNDERUTILIZED', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
