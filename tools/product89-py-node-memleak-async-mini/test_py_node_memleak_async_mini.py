#!/usr/bin/env python3
"""Unit tests for Product89 MIT Mini (174 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import py_node_memleak_async_mini as cli

VULN = {
    "v8_max_old_space_pct": 95,
    "event_loop_p99_ms": 400,
    "unhandled_rejections": "warn",
    "malloc_arena_max": 16,
    "zero_sync_in_async": False,
    "bounded_in_memory_caches": False,
    "close_wait_sockets": 240,
    "http_client_pooled": False,
}
HARD = {
    "v8_max_old_space_pct": 70,
    "event_loop_p99_ms": 12,
    "unhandled_rejections": "strict",
    "malloc_arena_max": 2,
    "zero_sync_in_async": True,
    "bounded_in_memory_caches": True,
    "close_wait_sockets": 0,
    "http_client_pooled": True,
}


class TestPyNodeMemLeakAsyncMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"RTDM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "py_node_memleak_async_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_triage_incident(self) -> None:
        p = Path(__file__).resolve().parent / "py_node_memleak_async_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--triage-incident", "oomkill-137"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["found"])

    def test_unknown_incident(self) -> None:
        self.assertFalse(cli.triage_incident("does-not-exist")["found"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"RTDM{i:03d}"
        setattr(TestPyNodeMemLeakAsyncMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {x["rule_id"] for x in cli.audit_config(VULN)}))
        setattr(TestPyNodeMemLeakAsyncMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {x["rule_id"] for x in cli.audit_config(HARD)}))
    for i in range(1, 52):
        cg = 1024 + i * 64
        setattr(TestPyNodeMemLeakAsyncMini, f"test_heap_safe_{i:02d}", lambda self, m=cg: self.assertTrue(cli.is_heap_headroom_safe(int(m * 0.70), m)))
    for i in range(1, 52):
        cg = 1024 + i * 64
        setattr(TestPyNodeMemLeakAsyncMini, f"test_heap_oom_{i:02d}", lambda self, m=cg: self.assertFalse(cli.is_heap_headroom_safe(int(m * 0.90), m)))
    slugs = ["oomkill-137", "event-loop-stall", "close-wait-leak", "slow-rss-creep"]
    for i in range(1, 51):
        s = slugs[i % len(slugs)]
        setattr(TestPyNodeMemLeakAsyncMini, f"test_triage_slug_{i:02d}", lambda self, sl=s: self.assertTrue(cli.triage_incident(sl)["found"]))


_gen()

if __name__ == "__main__":
    unittest.main()
