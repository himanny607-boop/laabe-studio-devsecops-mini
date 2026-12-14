#!/usr/bin/env python3
"""Unit tests for tripwire-ls245-agent-eval-sla-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import agent_eval_sla_mini as cli

VULN = {'golden_dataset_cases_min': 12, 'tool_schema_strict_validated': False, 'max_agent_steps_cap': 100, 'per_run_cost_breaker_active': False, 'ci_accuracy_regression_blocked': False, 'model_snapshot_pinned': False, 'p95_latency_ms_max': 28000, 'eval_scorecard_sha256_sealed': False}
HARD = {'golden_dataset_cases_min': 100, 'tool_schema_strict_validated': True, 'max_agent_steps_cap': 12, 'per_run_cost_breaker_active': True, 'ci_accuracy_regression_blocked': True, 'model_snapshot_pinned': True, 'p95_latency_ms_max': 4500, 'eval_scorecard_sha256_sealed': True}


class TestAgentEvalSlaMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"AEVLM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_eval("CODING_AGENT_REPO_PATCH", 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "agent_eval_sla_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "agent_eval_sla_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-eval", *["CODING_AGENT_REPO_PATCH", "12000", "3200", "95.5"]], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"AEVLM{i:03d}"
        setattr(TestAgentEvalSlaMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestAgentEvalSlaMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestAgentEvalSlaMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_eval(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 67):
        amt = 2000 + k * 500
        setattr(TestAgentEvalSlaMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_eval("CODING_AGENT_REPO_PATCH", t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestAgentEvalSlaMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_eval("CODING_AGENT_REPO_PATCH", t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
