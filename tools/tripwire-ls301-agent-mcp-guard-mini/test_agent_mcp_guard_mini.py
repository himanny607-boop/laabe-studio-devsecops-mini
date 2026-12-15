#!/usr/bin/env python3
"""Unit tests for tripwire-ls301-agent-mcp-guard-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import agent_mcp_guard_mini as cli

VULN = {'mcp_tool_manifest_pinned': False, 'destructive_tool_hitl_enforced': False, 'indirect_injection_isolated': False, 'max_delegated_token_minutes': 70.0, 'exfil_egress_blocked': False, 'agent_sandbox_isolated': False, 'tool_output_secret_redacted': False, 'mcp_registry_allowlist_only': False}
HARD = {'mcp_tool_manifest_pinned': True, 'destructive_tool_hitl_enforced': True, 'indirect_injection_isolated': True, 'max_delegated_token_minutes': 7.5, 'exfil_egress_blocked': True, 'agent_sandbox_isolated': True, 'tool_output_secret_redacted': True, 'mcp_registry_allowlist_only': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"AMCPM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'agent_mcp_guard_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'agent_mcp_guard_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-agent-risk', 'MCP_SERVER_ALLOWLIST_SANDBOX', '45000.0', '28.0', '185.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"AMCPM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('MCP_SERVER_ALLOWLIST_SANDBOX', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
