#!/usr/bin/env python3
"""Unit tests for LS-219 MIT Mini (174 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import agent_finops_cache_mini as cli

VULN = {
    "max_session_tokens": 900000,
    "daily_dev_budget_usd": 180.0,
    "monthly_hard_stop_enabled": False,
    "prompt_cache_enabled": False,
    "prompt_cache_hit_ratio": 0.12,
    "max_consecutive_tool_calls": 80,
    "model_tier_routing_enabled": False,
    "redact_prompts_in_cost_logs": False,
}
HARD = {
    "max_session_tokens": 180000,
    "daily_dev_budget_usd": 35.0,
    "monthly_hard_stop_enabled": True,
    "prompt_cache_enabled": True,
    "prompt_cache_hit_ratio": 0.78,
    "max_consecutive_tool_calls": 18,
    "model_tier_routing_enabled": True,
    "redact_prompts_in_cost_logs": True,
}


class TestAgentFinOpsMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"AFNM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "agent_finops_cache_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_session(self) -> None:
        p = Path(__file__).resolve().parent / "agent_finops_cache_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--check-session", "120000", "92000", "14000", "2.5", "14"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["allowed"])

    def test_invalid_inputs_rejected(self) -> None:
        self.assertFalse(cli.check_session(0, 0, 100, 1.0, 1)["allowed"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"AFNM{i:03d}"
        setattr(TestAgentFinOpsMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestAgentFinOpsMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    for i in range(1, 52):
        inp = 50000 + i * 2000
        cached = int(inp * 0.75)
        setattr(TestAgentFinOpsMini, f"test_session_ok_{i:02d}", lambda self, a=inp, b=cached: self.assertTrue(cli.check_session(a, b, 5000, 2.5, 10)["allowed"]))
    for i in range(1, 52):
        tools = 26 + i
        setattr(TestAgentFinOpsMini, f"test_loop_block_{i:02d}", lambda self, t=tools: self.assertFalse(cli.check_session(100000, 80000, 3000, 2.5, t)["allowed"]))
    for i in range(1, 51):
        cached = int(100000 * (0.05 + i * 0.01))
        setattr(TestAgentFinOpsMini, f"test_low_cache_block_{i:02d}", lambda self, c=cached: self.assertFalse(cli.check_session(100000, c, 3000, 2.5, 5)["allowed"]))


_gen()

if __name__ == "__main__":
    unittest.main()
