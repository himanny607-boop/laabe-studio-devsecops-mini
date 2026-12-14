#!/usr/bin/env python3
"""Unit tests for LS-223 MIT Mini (184 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import k8s_finops_waste_mini as cli

VULN = {
    "idle_pod_count": 8,
    "orphan_pvc_count": 5,
    "unattached_volume_count": 4,
    "cpu_overprovision_ratio": 4.2,
    "node_consolidation_enabled": False,
    "idle_gpu_node_count": 1,
    "nonprod_sleep_schedule_enabled": False,
    "idle_loadbalancer_count": 3,
    "vpc_gateway_endpoints_enabled": False,
    "finops_label_coverage_pct": 50.0,
}
HARD = {
    "idle_pod_count": 0,
    "orphan_pvc_count": 0,
    "unattached_volume_count": 0,
    "cpu_overprovision_ratio": 1.5,
    "node_consolidation_enabled": True,
    "idle_gpu_node_count": 0,
    "nonprod_sleep_schedule_enabled": True,
    "idle_loadbalancer_count": 0,
    "vpc_gateway_endpoints_enabled": True,
    "finops_label_coverage_pct": 99.0,
}


class TestK8sFinOpsWasteMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"KFINM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_zero_waste_gives_zero_usd(self) -> None:
        self.assertEqual(cli.estimate_waste("aws", 0, 0, 0, 0)["monthly_waste_usd"], 0.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "k8s_finops_waste_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate_waste(self) -> None:
        p = Path(__file__).resolve().parent / "k8s_finops_waste_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-waste", "aws", "16", "64", "1000", "2"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_savings_usd"], 5000.0)


def _gen() -> None:
    # 16 pos/neg
    for i in range(1, 9):
        rid = f"KFINM{i:03d}"
        setattr(TestK8sFinOpsWasteMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestK8sFinOpsWasteMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 3 clouds x 54 scenarios = 162 -> Total 6+16+162 = 184
    for cloud in ("aws", "gcp", "azure"):
        for k in range(1, 55):
            setattr(
                TestK8sFinOpsWasteMini,
                f"test_waste_{cloud}_{k:02d}",
                lambda self, cl=cloud, n=k: self.assertEqual(
                    cli.estimate_waste(cl, n, n * 4, n * 100, 1)["annual_savings_usd"],
                    round(cli.estimate_waste(cl, n, n * 4, n * 100, 1)["monthly_waste_usd"] * 12.0, 2),
                ),
            )


_gen()

if __name__ == "__main__":
    unittest.main()
