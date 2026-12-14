#!/usr/bin/env python3
"""Unit tests for tripwire-ls274-cache-stampede-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import cache_stampede_mini as cli

VULN = {'singleflight_coalescing_on': False, 'xfetch_early_refresh_on': False, 'ttl_jitter_pct': 2.0, 'penetration_bloom_or_null_cache': False, 'hotkey_l1_or_sharding_on': False, 'cdn_swr_sie_enabled': False, 'safe_eviction_policy_lfu': False, 'dangerous_redis_cmds_disabled': False}
HARD = {'singleflight_coalescing_on': True, 'xfetch_early_refresh_on': True, 'ttl_jitter_pct': 25.0, 'penetration_bloom_or_null_cache': True, 'hotkey_l1_or_sharding_on': True, 'cdn_swr_sie_enabled': True, 'safe_eviction_policy_lfu': True, 'dangerous_redis_cmds_disabled': True}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"CACHM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'cache_stampede_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'cache_stampede_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-cache', 'XFETCH_PROBABILISTIC_REFRESH', "10000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"CACHM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('XFETCH_PROBABILISTIC_REFRESH', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
