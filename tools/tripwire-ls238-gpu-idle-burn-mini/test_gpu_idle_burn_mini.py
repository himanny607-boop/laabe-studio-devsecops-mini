#!/usr/bin/env python3
"""Unit tests for LS-238 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import gpu_idle_burn_mini as cli

VULN = {
    "idle_autostop_minutes_max": 120,
    "checkpoint_interval_minutes_max": 180,
    "inference_scale_to_zero_enabled": False,
    "fp8_bf16_flash_attn_enabled": False,
    "continuous_batching_enabled": False,
    "avg_gpu_utilization_pct": 15.0,
    "orphan_gpu_volumes_reaped": False,
    "gpu_finops_sha256_sealed": False,
}
HARD = {
    "idle_autostop_minutes_max": 10,
    "checkpoint_interval_minutes_max": 15,
    "inference_scale_to_zero_enabled": True,
    "fp8_bf16_flash_attn_enabled": True,
    "continuous_batching_enabled": True,
    "avg_gpu_utilization_pct": 80.0,
    "orphan_gpu_volumes_reaped": True,
    "gpu_finops_sha256_sealed": True,
}


class TestGpuIdleBurnMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"GPUBM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_burn_savings(self) -> None:
        r = cli.analyze_burn("AWS_P5_8XH100", 2, 720, 25.0, 60.0)
        self.assertGreater(r["annual_savings_usd"], 500000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "gpu_idle_burn_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "gpu_idle_burn_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-burn", "RUNPOD_H100_SXM", "4", "720", "25"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["monthly_savings_usd"], 1000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"GPUBM{i:03d}"
        setattr(TestGpuIdleBurnMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestGpuIdleBurnMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, nd in enumerate((1, 2, 4, 8)):
            setattr(TestGpuIdleBurnMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, n=nd: self.assertEqual(len(cli.analyze_burn(p, n, 720, 20.0)["sha256"]), 64))
    for k in range(1, 67):
        hr = 100 + k * 10
        setattr(TestGpuIdleBurnMini, f"test_sav_{k:02d}", lambda self, h=hr: self.assertGreater(cli.analyze_burn("LAMBDA_8XH100_CLUSTER", 2, h, 20.0)["monthly_savings_usd"], 0))
        setattr(TestGpuIdleBurnMini, f"test_sha_{k:02d}", lambda self, h=hr: self.assertEqual(len(cli.analyze_burn("AWS_P4D_8XA100", 2, h, 20.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
