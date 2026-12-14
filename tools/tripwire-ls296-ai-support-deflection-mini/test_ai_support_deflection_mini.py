#!/usr/bin/env python3
"""Unit tests for tripwire-ls296-ai-support-deflection-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import ai_support_deflection_mini as cli

VULN = {'max_voice_latency_ms': 2610.0, 'refund_hitl_approval_enforced': False, 'kb_citation_grounding_enforced': False, 'max_retry_turns_before_handoff': 22.0, 'live_pii_pci_redacted': False, 'warm_handoff_context_passed': False, 'unauthorized_promise_blocked': False, 'support_prompt_injection_shield': False}
HARD = {'max_voice_latency_ms': 325.0, 'refund_hitl_approval_enforced': True, 'kb_citation_grounding_enforced': True, 'max_retry_turns_before_handoff': 1.5, 'live_pii_pci_redacted': True, 'warm_handoff_context_passed': True, 'unauthorized_promise_blocked': True, 'support_prompt_injection_shield': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"AISLM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'ai_support_deflection_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'ai_support_deflection_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-support-sla', 'WEBRTC_VOICE_AGENT_650MS_SLA', '45.0', '58.0', '14.5'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"AISLM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('WEBRTC_VOICE_AGENT_650MS_SLA', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
