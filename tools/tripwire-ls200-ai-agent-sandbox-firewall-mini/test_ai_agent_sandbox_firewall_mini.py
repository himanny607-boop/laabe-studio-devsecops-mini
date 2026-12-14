#!/usr/bin/env python3
"""Unit tests for AIAgentSandboxFirewall Mini (170 PASS · LS-200 200th Milestone Companion)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import ai_agent_sandbox_firewall_mini as mod

VULN = {
    "default_action": "allow",
    "allowed_tools": [],
    "allow_raw_shell": True,
    "ssrf_denied_cidrs": [],
    "fs_block_traversal": False,
    "fs_path_denylist": [],
    "hitl_required_tools": [],
    "sandbox": {"run_as_non_root": False, "read_only_rootfs": False},
    "dlp_pii_redaction": False,
    "output_prompt_injection_shield": False,
    "audit_hash_chain": "none",
}

HARD = {
    "default_action": "deny",
    "allowed_tools": ["fetch_docs", "deploy_prod"],
    "allow_raw_shell": False,
    "ssrf_denied_cidrs": ["127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16"],
    "fs_block_traversal": True,
    "fs_path_denylist": ["~/.ssh", ".env"],
    "hitl_required_tools": ["deploy_prod"],
    "sandbox": {"run_as_non_root": True, "read_only_rootfs": True},
    "dlp_pii_redaction": True,
    "output_prompt_injection_shield": True,
    "audit_hash_chain": "sha256",
}


class TestAIAgentSandboxFirewallMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_policy(VULN)}, {f"AGFM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "ai_agent_sandbox_firewall_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_check_url_ssrf(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "ai_agent_sandbox_firewall_mini.py"), "--check-url", "http://169.254.169.254/latest/meta-data/"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertTrue(json.loads(r.stdout)["ssrf_blocked"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"AGFM{i:03d}"
        setattr(TestAIAgentSandboxFirewallMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_policy(VULN)}))
        setattr(TestAIAgentSandboxFirewallMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_policy(HARD)}))
    for i in range(1, 51):
        setattr(TestAIAgentSandboxFirewallMini, f"test_ssrf_block_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_ssrf_blocked(f"http://10.0.{n}.5/admin")))
    for i in range(1, 51):
        setattr(TestAIAgentSandboxFirewallMini, f"test_cmd_reject_{i:02d}", lambda self, n=i: self.assertFalse(mod.is_cmd_safe(f"ls /tmp/{n}; id")))
    for i in range(1, 50):
        setattr(TestAIAgentSandboxFirewallMini, f"test_audit_chain_{i:02d}", lambda self, n=i: self.assertEqual(len(mod.hash_audit_event("0" * 64, f"agent-{n}", "fetch_docs", "ALLOW")), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
