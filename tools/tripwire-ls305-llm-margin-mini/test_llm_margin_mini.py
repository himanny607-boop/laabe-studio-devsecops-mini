#!/usr/bin/env python3
"""Unit tests for tripwire-ls305-llm-margin-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import llm_margin_mini as cli

VULN = {'static_prefix_ordered': False, 'min_cache_hit_ratio_pct': 13.75, 'cascade_model_router_on': False, 'async_batch_offload_on': False, 'min_ai_gross_margin_pct': 17.5, 'reasoning_budget_capped': False, 'stream_abort_on_disconnect': False, 'retry_loop_circuit_breaker_on': False}
HARD = {'static_prefix_ordered': True, 'min_cache_hit_ratio_pct': 82.5, 'cascade_model_router_on': True, 'async_batch_offload_on': True, 'min_ai_gross_margin_pct': 105.0, 'reasoning_budget_capped': True, 'stream_abort_on_disconnect': True, 'retry_loop_circuit_breaker_on': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"LLMRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'llm_margin_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'llm_margin_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-llm-margin', 'ANTHROPIC_EPHEMERAL_CACHE_90PCT', '38000.0', '62.0', '35.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"LLMRM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('ANTHROPIC_EPHEMERAL_CACHE_90PCT', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
