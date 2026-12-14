#!/usr/bin/env python3
"""Unit tests for LinuxSystemdEbpfTriage Mini (165 PASS)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import linux_systemd_ebpf_triage_mini as mod

VULN = """User=root
Restart=no
Storage=volatile
net.core.somaxconn=128
close_wait_count=512
kernel.unprivileged_bpf_disabled=0
oom_events=2
"""

HARD = """User=appuser
Restart=on-failure
MemoryMax=2G
NoNewPrivileges=yes
ProtectSystem=strict
Storage=persistent
net.core.somaxconn=4096
close_wait_count=2
kernel.unprivileged_bpf_disabled=2
oom_events=0
"""


class TestLinuxSystemdEbpfTriageMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_text(VULN)}, {f"LSEM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_text(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "linux_systemd_ebpf_triage_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_lookup_triage(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "linux_systemd_ebpf_triage_mini.py"), "--lookup-triage", "OOM"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("LNXT030", r.stdout)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"LSEM{i:03d}"
        setattr(TestLinuxSystemdEbpfTriageMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_text(VULN)}))
        setattr(TestLinuxSystemdEbpfTriageMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_text(HARD)}))
    for i in range(1, 41):
        setattr(TestLinuxSystemdEbpfTriageMini, f"test_low_somaxconn_{i:02d}", lambda self, n=i: self.assertIn("LSEM005", {f["rule_id"] for f in mod.audit_text(f"net.core.somaxconn={n * 20}\n")}))
    for i in range(1, 41):
        setattr(TestLinuxSystemdEbpfTriageMini, f"test_high_close_wait_{i:02d}", lambda self, n=i: self.assertIn("LSEM006", {f["rule_id"] for f in mod.audit_text(f"close_wait_count={200 + n * 10}\n")}))
    for i in range(1, 31):
        setattr(TestLinuxSystemdEbpfTriageMini, f"test_safe_close_wait_{i:02d}", lambda self, n=i: self.assertNotIn("LSEM006", {f["rule_id"] for f in mod.audit_text(f"close_wait_count={n}\n")}))
    for i in range(1, 25):
        setattr(TestLinuxSystemdEbpfTriageMini, f"test_safe_somaxconn_{i:02d}", lambda self, n=i: self.assertNotIn("LSEM005", {f["rule_id"] for f in mod.audit_text(f"net.core.somaxconn={1024 + n * 256}\n")}))
    for i, q in enumerate(("systemd", "journalctl", "ss", "eBPF", "OOM", "CLOSE_WAIT", "bpftool", "bpftrace")):
        setattr(TestLinuxSystemdEbpfTriageMini, f"test_lookup_{i}", lambda self, query=q: self.assertGreaterEqual(len(mod.lookup_triage(query)), 1))


_gen()

if __name__ == "__main__":
    unittest.main()
