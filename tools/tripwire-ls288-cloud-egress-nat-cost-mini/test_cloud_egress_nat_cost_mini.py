#!/usr/bin/env python3
"""Unit tests for tripwire-ls288-cloud-egress-nat-cost-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import cloud_egress_nat_cost_mini as cli

VULN = {'s3_gcs_gateway_endpoint_on': False, 'nat_privatelink_offload_on': False, 'k8s_topology_aware_routing': False, 'cdn_origin_shield_enabled': False, 'ecr_registry_vpc_endpoint_on': False, 'cross_region_repl_capped': False, 'internal_lb_dns_enforced': False, 'kafka_rack_aware_fetch_on': False}
HARD = {'s3_gcs_gateway_endpoint_on': True, 'nat_privatelink_offload_on': True, 'k8s_topology_aware_routing': True, 'cdn_origin_shield_enabled': True, 'ecr_registry_vpc_endpoint_on': True, 'cross_region_repl_capped': True, 'internal_lb_dns_enforced': True, 'kafka_rack_aware_fetch_on': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"EGRSM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'cloud_egress_nat_cost_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'cloud_egress_nat_cost_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-egress-cost', 'S3_GCS_GATEWAY_ENDPOINT', '42.0', '18.5', '62.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"EGRSM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('S3_GCS_GATEWAY_ENDPOINT', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
