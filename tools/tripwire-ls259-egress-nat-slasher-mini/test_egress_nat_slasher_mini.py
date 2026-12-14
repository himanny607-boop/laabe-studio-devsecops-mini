#!/usr/bin/env python3
"""Unit tests for tripwire-ls259-egress-nat-slasher-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import egress_nat_slasher_mini as cli

VULN = {'s3_dynamodb_gateway_endpoints_active': False, 'k8s_topology_aware_routing_enabled': False, 'container_registry_private_endpoint': False, 'cdn_zero_egress_origin_shield': False, 'internal_public_ip_hairpin_blocked': False, 'cross_az_traffic_pct_max': 68.0, 'idle_nat_gateways_decommissioned': False, 'egress_anomaly_alert_pct_max': 250.0}
HARD = {'s3_dynamodb_gateway_endpoints_active': True, 'k8s_topology_aware_routing_enabled': True, 'container_registry_private_endpoint': True, 'cdn_zero_egress_origin_shield': True, 'internal_public_ip_hairpin_blocked': True, 'cross_az_traffic_pct_max': 6.0, 'idle_nat_gateways_decommissioned': True, 'egress_anomaly_alert_pct_max': 12.0}


class TestLS259Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"ENATM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "egress_nat_slasher_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "egress_nat_slasher_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-egress", "AWS_NAT_S3_GATEWAY_EP", "100000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"ENATM{i:03d}"
        setattr(TestLS259Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestLS259Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestLS259Mini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestLS259Mini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario("AWS_NAT_S3_GATEWAY_EP", a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
