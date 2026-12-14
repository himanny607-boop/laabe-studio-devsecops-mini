#!/usr/bin/env python3
"""Unit tests for LS-229 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import serverless_egress_mini as cli

VULN = {
    "lambda_recursive_loop_detection_terminate": False,
    "lambda_reserved_concurrency_set": False,
    "max_reserved_concurrency": 1000,
    "vercel_spend_management_hard_pause": False,
    "s3_dynamodb_vpc_gateway_endpoints_attached": False,
    "static_assets_offloaded_from_raw_s3": False,
    "nextjs_image_domains_allowlisted": False,
    "edge_waf_rate_limit_enabled": False,
    "max_loop_depth": 10,
    "log_retention_days": 365,
    "prod_verbose_debug_logging": True,
}
HARD = {
    "lambda_recursive_loop_detection_terminate": True,
    "lambda_reserved_concurrency_set": True,
    "max_reserved_concurrency": 50,
    "vercel_spend_management_hard_pause": True,
    "s3_dynamodb_vpc_gateway_endpoints_attached": True,
    "static_assets_offloaded_from_raw_s3": True,
    "nextjs_image_domains_allowlisted": True,
    "edge_waf_rate_limit_enabled": True,
    "max_loop_depth": 3,
    "log_retention_days": 14,
    "prod_verbose_debug_logging": False,
}


class TestServerlessEgressMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"EGRSM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_loop_guard_blocks_and_allows(self) -> None:
        self.assertTrue(cli.check_loop_guard(1, 2.0)["allowed"])
        self.assertEqual(cli.check_loop_guard(3, 1.0)["status_code"], 508)
        self.assertEqual(cli.check_loop_guard(0, 15.0)["status_code"], 413)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "serverless_egress_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate_savings(self) -> None:
        p = Path(__file__).resolve().parent / "serverless_egress_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-savings", "10000", "5000", "4000"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_savings_usd"], 15000)


def _gen() -> None:
    # 16 pos/neg rules
    for i in range(1, 9):
        rid = f"EGRSM{i:03d}"
        setattr(TestServerlessEgressMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestServerlessEgressMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    # 84 egress savings sweeps + 84 loop/payload guard checks = 168 -> Total 6 + 16 + 168 = 190
    for k in range(1, 85):
        s3 = k * 300.0
        nat = k * 150.0
        vdt = k * 100.0
        setattr(TestServerlessEgressMini, f"test_sav_{k:02d}", lambda self, a=s3, b=nat, c=vdt: self.assertGreater(cli.estimate_egress_savings(a, b, c)["monthly_savings_usd"], 0.0))
        setattr(TestServerlessEgressMini, f"test_guard_{k:02d}", lambda self, d=k + 2: self.assertEqual(cli.check_loop_guard(d, 1.0)["status_code"], 508))


_gen()

if __name__ == "__main__":
    unittest.main()
