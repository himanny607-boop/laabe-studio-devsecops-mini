#!/usr/bin/env python3
"""Unit tests for API Gateway TokenBucket & Adaptive RateLimit Mini (168 PASS · LS-214 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import api_gateway_ratelimit_mini as mod

VULN = {
    "atomic_lua_evalsha": False,
    "trusted_proxy_hops_enforced": False,
    "auth_route_rpm": 120,
    "per_tenant_isolation": False,
    "refill_per_sec": 10,
    "burst_capacity": 200,
    "aimd_enabled": False,
    "standard_headers": False,
    "failover_circuit_breaker": False,
}

HARD = {
    "atomic_lua_evalsha": True,
    "trusted_proxy_hops_enforced": True,
    "auth_route_rpm": 5,
    "per_tenant_isolation": True,
    "refill_per_sec": 50,
    "burst_capacity": 150,
    "aimd_enabled": True,
    "standard_headers": True,
    "failover_circuit_breaker": True,
}


class TestApiGatewayRateLimitMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_gateway_policy(VULN)}, {f"RLM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_gateway_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "api_gateway_ratelimit_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_sim_bucket_ok_and_block(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "api_gateway_ratelimit_mini.py"), "--sim-bucket", "10", "50", "10", "5"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["allowed"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "api_gateway_ratelimit_mini.py"), "--sim-bucket", "1", "50", "10", "5"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"RLM{i:03d}"
        setattr(TestApiGatewayRateLimitMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_gateway_policy(VULN)}))
        setattr(TestApiGatewayRateLimitMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_gateway_policy(HARD)}))
    for i in range(1, 51):
        setattr(TestApiGatewayRateLimitMini, f"test_allow_{i:02d}", lambda self, n=i: self.assertTrue(mod.allow_token_bucket(5.0 + n, 100.0, 20.0, 0.5, 5.0, 80.0)))
    for i in range(1, 51):
        setattr(TestApiGatewayRateLimitMini, f"test_block_{i:02d}", lambda self, n=i: self.assertFalse(mod.allow_token_bucket(0.2, 20.0, 2.0, 0.1, 4.0 + (n % 5), 400.0)))
    for i in range(1, 48):
        setattr(TestApiGatewayRateLimitMini, f"test_burst_ok_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_burst_ratio_safe(float(10 + n), float((10 + n) * (1 + (n % 4))))))


_gen()

if __name__ == "__main__":
    unittest.main()
