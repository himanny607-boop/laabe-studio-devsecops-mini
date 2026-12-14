#!/usr/bin/env python3
"""Unit tests for Docker Buildx & OOM Triage Mini (166 PASS · Product84 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import docker_buildx_compose_triage_mini as mod

VULN = {
    "memory_limit_mb": 0,
    "run_as_uid": 0,
    "privileged": True,
    "mount_docker_sock": True,
    "init_tini": False,
    "log_max_size_mb": 0,
    "healthcheck_enabled": False,
    "cap_drop_all": False,
    "read_only_rootfs": False,
}

HARD = {
    "memory_limit_mb": 1024,
    "run_as_uid": 10001,
    "privileged": False,
    "mount_docker_sock": False,
    "init_tini": True,
    "log_max_size_mb": 20,
    "healthcheck_enabled": True,
    "cap_drop_all": True,
    "read_only_rootfs": True,
}


class TestDockerBuildxOomMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_config(VULN)}, {f"DKTM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_config(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "docker_buildx_compose_triage_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_triage_exit_137(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "docker_buildx_compose_triage_mini.py"), "--triage-exit", "137"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("OOMKill", json.loads(r.stdout)["diagnosis"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"DKTM{i:03d}"
        setattr(TestDockerBuildxOomMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_config(VULN)}))
        setattr(TestDockerBuildxOomMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_config(HARD)}))
    for i in range(1, 51):
        mem = 256 * i
        setattr(TestDockerBuildxOomMini, f"test_heap_budget_{i:02d}", lambda self, m=mem: self.assertEqual(mod.heap_budget_mb(m), int(m * 0.75)))
    for i in range(1, 51):
        code = [137, 139, 143, 126, 127][i % 5]
        setattr(TestDockerBuildxOomMini, f"test_known_exit_{i:02d}", lambda self, c=code: self.assertGreater(len(mod.triage_exit(c)), 10))
    for i in range(1, 46):
        setattr(TestDockerBuildxOomMini, f"test_unknown_exit_{i:02d}", lambda self, n=i: self.assertIn(f"Exit {200 + n}", mod.triage_exit(200 + n)))


_gen()

if __name__ == "__main__":
    unittest.main()
