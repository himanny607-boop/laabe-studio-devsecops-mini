#!/usr/bin/env python3
"""Unit tests for K8s GPU FinOps Idle Waste & Spot Mini (172 PASS · LS-218 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import k8s_gpu_finops_mini as mod

VULN = {
    "idle_reclaim": False,
    "idle_reclaim_min": 180,
    "spot_drain_handler": False,
    "mig_slicing": False,
    "gpu_quota_limits": False,
    "scale_to_zero": False,
    "checkpoint_min": 90,
    "gpu_taints": False,
    "budget_breaker_and_xid_drain": False,
}

HARD = {
    "idle_reclaim": True,
    "idle_reclaim_min": 20,
    "spot_drain_handler": True,
    "mig_slicing": True,
    "gpu_quota_limits": True,
    "scale_to_zero": True,
    "checkpoint_min": 10,
    "gpu_taints": True,
    "budget_breaker_and_xid_drain": True,
}


class TestK8sGpuFinOpsMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_gpu_policy(VULN)}, {f"GPUM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_gpu_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "k8s_gpu_finops_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_spot_ok_and_block(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "k8s_gpu_finops_mini.py"), "--check-spot", "120", "35", "10", "4"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["spot_safe"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "k8s_gpu_finops_mini.py"), "--check-spot", "120", "110", "30", "1"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"GPUM{i:03d}"
        setattr(TestK8sGpuFinOpsMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_gpu_policy(VULN)}))
        setattr(TestK8sGpuFinOpsMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_gpu_policy(HARD)}))
    for i in range(1, 52):
        setattr(TestK8sGpuFinOpsMini, f"test_spot_ok_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_spot_eviction_safe(120, 15 + (n % 60), 5 + (n % 10), 3 + (n % 4))))
    for i in range(1, 51):
        setattr(TestK8sGpuFinOpsMini, f"test_spot_bad_{i:02d}", lambda self, n=i: self.assertFalse(mod.is_spot_eviction_safe(120, 105 + (n % 20), 10, 4)))
    for i in range(1, 51):
        setattr(TestK8sGpuFinOpsMini, f"test_waste_{i:02d}", lambda self, n=i: self.assertGreater(mod.monthly_idle_waste(n, 3.8, 30.0), 0.0))


_gen()

if __name__ == "__main__":
    unittest.main()
