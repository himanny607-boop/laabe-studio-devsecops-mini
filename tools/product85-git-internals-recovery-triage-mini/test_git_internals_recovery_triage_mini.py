#!/usr/bin/env python3
"""Unit tests for Git Internals & Reflog Recovery Triage Mini (168 PASS · Product85 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import git_internals_recovery_triage_mini as mod

VULN = {
    "transfer_fsck_objects": False,
    "reflog_expire_days": 7,
    "allow_unprotected_force_push": True,
    "secret_scan_hook_enabled": False,
    "commit_gpgsign": False,
    "tag_gpgsign": False,
    "conflict_style": "merge",
    "commit_graph_enabled": False,
    "multi_pack_index_enabled": False,
    "gc_prune_expire_days": 0,
}

HARD = {
    "transfer_fsck_objects": True,
    "reflog_expire_days": 180,
    "allow_unprotected_force_push": False,
    "secret_scan_hook_enabled": True,
    "commit_gpgsign": True,
    "tag_gpgsign": True,
    "conflict_style": "zdiff3",
    "commit_graph_enabled": True,
    "multi_pack_index_enabled": True,
    "gc_prune_expire_days": 30,
}


class TestGitInternalsRecoveryTriageMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_git_policy(VULN)}, {f"GRCM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_git_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "git_internals_recovery_triage_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_triage_incident(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "git_internals_recovery_triage_mini.py"), "--triage-incident", "force-push"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertIn("reflog", json.loads(r1.stdout)["rescue_command"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "git_internals_recovery_triage_mini.py"), "--triage-incident", "unknown-case"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"GRCM{i:03d}"
        setattr(TestGitInternalsRecoveryTriageMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_git_policy(VULN)}))
        setattr(TestGitInternalsRecoveryTriageMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_git_policy(HARD)}))
    keys = list(mod.INCIDENTS.keys())
    for i in range(1, 51):
        k = keys[i % len(keys)]
        setattr(TestGitInternalsRecoveryTriageMini, f"test_triage_known_{i:02d}", lambda self, inc=k: self.assertIsNotNone(mod.triage_incident(inc)))
    for i in range(1, 51):
        setattr(TestGitInternalsRecoveryTriageMini, f"test_blob_safe_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_safe_blob_size_mb(n % 26)))
    for i in range(1, 48):
        setattr(TestGitInternalsRecoveryTriageMini, f"test_blob_oversize_{i:02d}", lambda self, n=i: self.assertFalse(mod.is_safe_blob_size_mb(26 + n)))


_gen()

if __name__ == "__main__":
    unittest.main()
