#!/usr/bin/env python3
"""Unit tests for tripwire-ls256-finops-ri-spot-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import finops_ri_spot_mini as cli

VULN = {'aws_compute_sp_coverage_pct_min': 22.0, 'azure_gcp_cud_coverage_tracked': False, 'volatile_workload_3yr_lock_blocked': False, 'spot_diversification_types_min': 1.0, 'spot_eviction_drain_handler_live': False, 'ri_sp_utilization_pct_min': 58.0, 'nonprod_offhours_schedule_active': False, 'finops_arbitrage_sha256_sealed': False}
HARD = {'aws_compute_sp_coverage_pct_min': 76.0, 'azure_gcp_cud_coverage_tracked': True, 'volatile_workload_3yr_lock_blocked': True, 'spot_diversification_types_min': 6.0, 'spot_eviction_drain_handler_live': True, 'ri_sp_utilization_pct_min': 95.0, 'nonprod_offhours_schedule_active': True, 'finops_arbitrage_sha256_sealed': True}


class TestFinopsRiSpotMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"FNRIM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_scenario("AWS_EKS_MICROSERVICES", 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "finops_ri_spot_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "finops_ri_spot_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-finops", *['AWS_EKS_MICROSERVICES', '1500000', '48', '42']], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"FNRIM{i:03d}"
        setattr(TestFinopsRiSpotMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestFinopsRiSpotMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestFinopsRiSpotMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_scenario(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 73):
        amt = 2000 + k * 500
        setattr(TestFinopsRiSpotMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_scenario("AWS_EKS_MICROSERVICES", t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestFinopsRiSpotMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_scenario("AWS_EKS_MICROSERVICES", t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
