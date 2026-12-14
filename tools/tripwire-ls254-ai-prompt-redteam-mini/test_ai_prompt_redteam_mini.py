#!/usr/bin/env python3
"""Unit tests for tripwire-ls254-ai-prompt-redteam-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import ai_prompt_redteam_mini as cli

VULN = {'system_prompt_xml_isolated': False, 'markdown_external_image_blocked': False, 'mcp_tool_schema_sha256_pinned': False, 'indirect_rag_injection_scanned': False, 'safetensors_only_pickle_banned': False, 'rag_vector_tenant_acl_enforced': False, 'outbound_secret_token_dlp_active': False, 'destructive_tool_hitl_required': False}
HARD = {'system_prompt_xml_isolated': True, 'markdown_external_image_blocked': True, 'mcp_tool_schema_sha256_pinned': True, 'indirect_rag_injection_scanned': True, 'safetensors_only_pickle_banned': True, 'rag_vector_tenant_acl_enforced': True, 'outbound_secret_token_dlp_active': True, 'destructive_tool_hitl_required': True}


class TestAiPromptRedteamMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"AIPRM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_scenario("ENTERPRISE_COPILOT_RAG", 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "ai_prompt_redteam_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "ai_prompt_redteam_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-redteam", *['ENTERPRISE_COPILOT_RAG', '420', '180', '6.5']], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"AIPRM{i:03d}"
        setattr(TestAiPromptRedteamMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestAiPromptRedteamMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestAiPromptRedteamMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_scenario(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 73):
        amt = 2000 + k * 500
        setattr(TestAiPromptRedteamMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_scenario("ENTERPRISE_COPILOT_RAG", t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestAiPromptRedteamMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_scenario("ENTERPRISE_COPILOT_RAG", t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
