#!/usr/bin/env python3
"""Unit tests for GraphQL Depth & Batch Guard Mini (166 PASS · LS-205 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import graphql_depth_batch_authz_mini as mod

VULN = {
    "max_query_depth": 50,
    "max_complexity": 99999,
    "max_batch_size": 100,
    "max_aliases": 80,
    "field_level_authz_enforced": False,
    "introspection_enabled": True,
    "persisted_queries_required": False,
    "cost_weighted_ratelimit": False,
}

HARD = {
    "max_query_depth": 6,
    "max_complexity": 500,
    "max_batch_size": 5,
    "max_aliases": 8,
    "field_level_authz_enforced": True,
    "introspection_enabled": False,
    "persisted_queries_required": True,
    "cost_weighted_ratelimit": True,
}


class TestGraphQLDepthBatchMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_policy(VULN)}, {f"GQLM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "graphql_depth_batch_authz_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_measure_depth(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "graphql_depth_batch_authz_mini.py"), "--measure-depth", "{ a { b { c } } }"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["depth"], 3)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"GQLM{i:03d}"
        setattr(TestGraphQLDepthBatchMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_policy(VULN)}))
        setattr(TestGraphQLDepthBatchMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_policy(HARD)}))
    for i in range(1, 51):
        d = (i % 8) + 1
        q = "{" * d + "id" + "}" * d
        setattr(TestGraphQLDepthBatchMini, f"test_depth_exact_{i:02d}", lambda self, q=q, exp=d: self.assertEqual(mod.measure_depth(q), exp))
    for i in range(1, 51):
        setattr(TestGraphQLDepthBatchMini, f"test_batch_block_{i:02d}", lambda self, n=i: self.assertFalse(mod.allow_batch(10 + n, 10)))
    for i in range(1, 46):
        setattr(TestGraphQLDepthBatchMini, f"test_batch_ok_{i:02d}", lambda self, n=i: self.assertTrue(mod.allow_batch((n % 10) + 1, 10)))


_gen()

if __name__ == "__main__":
    unittest.main()
