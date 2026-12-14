#!/usr/bin/env python3
"""Unit tests for tripwire-ls251-llm-guardrail-proxy-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import llm_guardrail_proxy_mini as cli

VULN = {'pre_llm_pii_redacted': False, 'grounding_score_min': 0.17, 'injection_guard_active': False, 'json_schema_validated': False, 'system_prompt_canary_active': False, 'zero_data_retention_enforced': False, 'unauthorized_commitment_blocked': False, 'tool_args_rbac_validated': False}
HARD = {'pre_llm_pii_redacted': True, 'grounding_score_min': 0.98, 'injection_guard_active': True, 'json_schema_validated': True, 'system_prompt_canary_active': True, 'zero_data_retention_enforced': True, 'unauthorized_commitment_blocked': True, 'tool_args_rbac_validated': True}


class TestLlmGuardrailProxyMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"LLMGM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_scenario('FINTECH_SUPPORT_AGENT', 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "llm_guardrail_proxy_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "llm_guardrail_proxy_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-guardrail", *['FINTECH_SUPPORT_AGENT', "50000", "3200", "85.5"]], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"LLMGM{i:03d}"
        setattr(TestLlmGuardrailProxyMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestLlmGuardrailProxyMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestLlmGuardrailProxyMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_scenario(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 67):
        amt = 2000 + k * 500
        setattr(TestLlmGuardrailProxyMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_scenario('FINTECH_SUPPORT_AGENT', t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestLlmGuardrailProxyMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_scenario('FINTECH_SUPPORT_AGENT', t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
