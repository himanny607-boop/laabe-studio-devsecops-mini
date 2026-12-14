#!/usr/bin/env python3
"""Unit tests for tripwire-ls253-api-gateway-ddos-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import api_gateway_ddos_mini as cli

VULN = {'graphql_max_depth_limit': 29.0, 'graphql_complexity_budget_max': 3501.0, 'graphql_introspection_disabled_prod': False, 'graphql_batch_array_max': 36.0, 'distributed_token_bucket_enabled': False, 'jwt_alg_none_rejected': False, 'ssrf_metadata_cidr_blocked': False, 'serverless_concurrency_ceiling_set': False}
HARD = {'graphql_max_depth_limit': 4.0, 'graphql_complexity_budget_max': 500.0, 'graphql_introspection_disabled_prod': True, 'graphql_batch_array_max': 5.0, 'distributed_token_bucket_enabled': True, 'jwt_alg_none_rejected': True, 'ssrf_metadata_cidr_blocked': True, 'serverless_concurrency_ceiling_set': True}


class TestApiGatewayDdosMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"APIGM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_scenario("PUBLIC_GRAPHQL_SAAS_API", 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "api_gateway_ddos_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "api_gateway_ddos_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-gateway", *['PUBLIC_GRAPHQL_SAAS_API', '8500', '18.5', '14']], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"APIGM{i:03d}"
        setattr(TestApiGatewayDdosMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestApiGatewayDdosMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestApiGatewayDdosMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_scenario(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 73):
        amt = 2000 + k * 500
        setattr(TestApiGatewayDdosMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_scenario("PUBLIC_GRAPHQL_SAAS_API", t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestApiGatewayDdosMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_scenario("PUBLIC_GRAPHQL_SAAS_API", t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
