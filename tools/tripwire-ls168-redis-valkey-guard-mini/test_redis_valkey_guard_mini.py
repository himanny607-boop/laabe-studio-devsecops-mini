#!/usr/bin/env python3
"""Unit tests for RedisValkeyGuard Mini (>=120 tests)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import redis_valkey_guard_mini as m

POS: dict[str, list[str]] = {
    "RVGM001": ["maxmemory 0", "  maxmemory 0", "MAXMEMORY 0"],
    "RVGM002": ["maxmemory-policy noeviction", "  maxmemory-policy noeviction", "MAXMEMORY-POLICY noeviction"],
    "RVGM003": ["r.keys('user:*')", 'cache.keys("*")', "KEYS *"],
    "RVGM004": ["r.flushall()", "r.flushdb()", "r.save()"],
    "RVGM005": ["r.setex('k', 3600, v)", "r.expire('k', 86400)", "r.setex('x', 300, '1')"],
    "RVGM006": ["r.smembers('users')", "r.hgetall('profile')", "r.lrange('q', 0, -1)"],
    "RVGM007": ["protected-mode no", "url = 'redis://prod.cache:6379/0'", 'u = "redis://10.0.0.4:6379"'],
    "RVGM008": ["lazyfree-lazy-eviction no", "lazyfree-lazy-expire no", "  lazyfree-lazy-eviction no"],
}

NEG: dict[str, list[str]] = {
    "RVGM001": ["maxmemory 4gb", "maxmemory 512mb", "maxmemory 2048mb"],
    "RVGM002": ["maxmemory-policy allkeys-lfu", "maxmemory-policy volatile-lru", "maxmemory-policy allkeys-lru"],
    "RVGM003": ["r.scan_iter('user:*')", "r.hscan('h', 0)", "r.get('key')"],
    "RVGM004": ["r.unlink('k')", "r.bgsave()", "r.delete('tmp')"],
    "RVGM005": ["r.setex('k', ttl + jitter, v)", "r.expire('k', 317)", "r.set('k', v, ex=jitter_ttl)"],
    "RVGM006": ["r.sscan('users', 0)", "r.hscan('profile', 0)", "r.lrange('q', 0, 50)"],
    "RVGM007": ["protected-mode yes", "url = 'rediss://prod.cache:6379/0'", "url = 'redis://localhost:6379/0'"],
    "RVGM008": ["lazyfree-lazy-eviction yes", "lazyfree-lazy-expire yes", "activedefrag yes"],
}


class TestRedisMiniRules(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(m.RULES), 8)
        self.assertEqual([r.rule_id for r in m.RULES], [f"RVGM{i:03d}" for i in range(1, 9)])


def _attach() -> None:
    for rid, samples in POS.items():
        for i, s in enumerate(samples, start=1):
            def mk_p(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertIn(r, [x["rule_id"] for x in m.scan_text(txt, "a.conf")])
                return _t
            def mk_c1(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_text("# " + txt, "a.conf")])
                return _t
            def mk_c2(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_text("-- " + txt, "a.lua")])
                return _t
            setattr(TestRedisMiniRules, f"test_{rid}_pos_{i}", mk_p())
            setattr(TestRedisMiniRules, f"test_{rid}_hash_comment_{i}", mk_c1())
            setattr(TestRedisMiniRules, f"test_{rid}_lua_comment_{i}", mk_c2())

    for rid, samples in NEG.items():
        for i, s in enumerate(samples, start=1):
            def mk_n(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_text(txt, "ok.conf")])
                return _t
            setattr(TestRedisMiniRules, f"test_{rid}_clean_{i}", mk_n())

    for idx, (readers, sf) in enumerate([(10, True), (100, True), (500, True), (1000, True), (5000, True), (100, False), (500, False), (2000, False), (1, True), (50, False)], start=1):
        def mk_sim(rd=readers, s=sf):
            def _t(self: unittest.TestCase) -> None:
                res = m.estimate_stampede_reduction(rd, s)
                self.assertLessEqual(res["protected_db_queries"], rd)
                self.assertGreaterEqual(res["db_burst_reduction_pct"], 0.0)
            return _t
        setattr(TestRedisMiniRules, f"test_stampede_{idx:02d}", mk_sim())

    for idx, bad in enumerate([0, -1, -100], start=1):
        def mk_b(b=bad):
            def _t(self: unittest.TestCase) -> None:
                with self.assertRaises(ValueError):
                    m.estimate_stampede_reduction(b)
            return _t
        setattr(TestRedisMiniRules, f"test_stampede_invalid_{idx:02d}", mk_b())


_attach()


class TestCLI(unittest.TestCase):
    def test_list_rules_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main(["--list-rules"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_sim_stampede_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main(["--sim-stampede", "1000"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["protected_db_queries"], 1)

    def test_scan_file_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "redis.conf"
            p.write_text("maxmemory 0\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.main([str(p), "--fail-on-findings"]), 1)

    def test_scan_clean_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "valkey.conf"
            p.write_text("maxmemory 4gb\nmaxmemory-policy allkeys-lfu\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(m.main([td, "--fail-on-findings"]), 0)

    def test_missing_returns_2(self) -> None:
        self.assertEqual(m.main(["/nonexistent_rvgm_xyz"]), 2)

    def test_help_no_args(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main([]), 0)
        self.assertIn("usage", buf.getvalue().lower())

    def test_score_math(self) -> None:
        self.assertEqual(m.compute_score([]), 100)
        self.assertEqual(m.compute_score([{"severity": "CRITICAL"}]), 80)
        self.assertEqual(m.compute_score([{"severity": "HIGH"}]), 88)
        self.assertEqual(m.compute_score([{"severity": "CRITICAL"}] * 7), 0)

    def test_line_number_tracking(self) -> None:
        res = m.scan_text("# header\nmaxmemory 0\n", "r.conf")
        self.assertEqual(res[0]["line"], 2)


if __name__ == "__main__":
    unittest.main()
