#!/usr/bin/env python3
"""Unit tests for RedisValkeyStampedeGuard Mini (165 PASS)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import redis_valkey_stampede_mini as mod

VULN = """protected-mode no
maxmemory 0
maxmemory-policy noeviction
ttl_jitter_pct=0
singleflight_lock=false
negative_cache_ttl_sec=0
"""

HARD = """protected-mode yes
requirepass __REDACTED__
maxmemory 4gb
maxmemory-policy allkeys-lfu
lazyfree-lazy-eviction yes
lazyfree-lazy-expire yes
ttl_jitter_pct=15
singleflight_lock=true
negative_cache_ttl_sec=60
socket_timeout_ms=150
cb_failure_threshold=5
"""


class TestRedisValkeyStampedeGuardMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_text(VULN)}, {f"RVCM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_text(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "redis_valkey_stampede_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_simulate_stampede(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "redis_valkey_stampede_mini.py"), "--simulate-stampede", "20000"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["reduction_pct"], 95.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"RVCM{i:03d}"
        setattr(TestRedisValkeyStampedeGuardMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_text(VULN)}))
        setattr(TestRedisValkeyStampedeGuardMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_text(HARD)}))
    for i in range(1, 51):
        setattr(TestRedisValkeyStampedeGuardMini, f"test_sim_{i:02d}", lambda self, n=i: self.assertGreater(mod.simulate_stampede(n * 1000)["reduction_pct"], 95.0))
    for i in range(1, 51):
        setattr(TestRedisValkeyStampedeGuardMini, f"test_shard_{i:02d}", lambda self, n=i: self.assertIn("#s", mod.shard_key(f"promo:hot:{n}", 8)))
    for i in range(1, 45):
        setattr(TestRedisValkeyStampedeGuardMini, f"test_sim_unprot_{i:02d}", lambda self, n=i: self.assertEqual(mod.simulate_stampede(n * 500, singleflight=False, jitter_pct=0)["reduction_pct"], 0.0))


_gen()

if __name__ == "__main__":
    unittest.main()
