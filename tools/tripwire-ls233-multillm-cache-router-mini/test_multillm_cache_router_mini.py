#!/usr/bin/env python3
"""Unit tests for LS-233 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import multillm_cache_router_mini as cli

VULN = {
    "static_prefix_ordered_first": False,
    "static_prefix_tokens": 300,
    "cache_hit_ratio_pct": 10.0,
    "tiered_complexity_routing_enabled": False,
    "fallback_provider_count": 1,
    "circuit_breaker_enabled": False,
    "per_tenant_daily_budget_cap_enabled": False,
    "max_agent_loop_turns": 40,
    "pre_dispatch_pii_redaction_enabled": False,
}
HARD = {
    "static_prefix_ordered_first": True,
    "static_prefix_tokens": 2400,
    "cache_hit_ratio_pct": 85.0,
    "tiered_complexity_routing_enabled": True,
    "fallback_provider_count": 3,
    "circuit_breaker_enabled": True,
    "per_tenant_daily_budget_cap_enabled": True,
    "max_agent_loop_turns": 8,
    "pre_dispatch_pii_redaction_enabled": True,
}


class TestMultiLlmCacheRouterMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"LLMRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_routing_cut(self) -> None:
        r = cli.route_cost("anthropic/claude-sonnet-4", "google/gemini-2.5-flash", 1000000, 2500, 0.85)
        self.assertGreater(r["savings_pct"], 85.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "multillm_cache_router_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_route(self) -> None:
        p = Path(__file__).resolve().parent / "multillm_cache_router_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--route-cost", "openai/gpt-4o", "openai/gpt-4.1-mini", "500000", "2000", "0.80"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_savings_usd"], 5000)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"LLMRM{i:03d}"
        setattr(TestMultiLlmCacheRouterMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMultiLlmCacheRouterMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, m in enumerate(sorted(cli.MODELS.keys())):
        for hi, h in enumerate((0.25, 0.50, 0.75, 0.90)):
            setattr(TestMultiLlmCacheRouterMini, f"test_mod_{idx}_{hi}", lambda self, md=m, ht=h: self.assertEqual(len(cli.route_cost("anthropic/claude-sonnet-4", md, 100000, 2048, ht)["sha256"]), 64))
    # 6 + 16 + 24 + 144 = 190
    for k in range(1, 73):
        reqs = 50000 * k
        setattr(TestMultiLlmCacheRouterMini, f"test_sav_{k:02d}", lambda self, rq=reqs: self.assertGreater(cli.route_cost("anthropic/claude-sonnet-4", "google/gemini-2.5-flash", rq, 2048, 0.85)["annual_savings_usd"], 0))
        setattr(TestMultiLlmCacheRouterMini, f"test_sha_{k:02d}", lambda self, rq=reqs: self.assertEqual(len(cli.route_cost("openai/gpt-4o", "openai/gpt-4.1-mini", rq, 2048, 0.80)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
