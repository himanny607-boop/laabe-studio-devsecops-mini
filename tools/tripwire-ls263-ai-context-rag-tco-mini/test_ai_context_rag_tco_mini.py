#!/usr/bin/env python3
"""Unit tests for tripwire-ls263-ai-context-rag-tco-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import ai_context_rag_tco_mini as cli

VULN = {'prompt_cache_hit_pct_min': 21.0, 'max_context_tokens_per_turn': 120010, 'embedding_drift_delta_max': 1.36, 'embedding_model_version_pinned': False, 'rag_vs_finetune_tco_gated': False, 'reranked_top_k_max': 40, 'slm_cascade_route_pct_min': 22.75, 'vector_acl_prefilter_enforced': False}
HARD = {'prompt_cache_hit_pct_min': 72.0, 'max_context_tokens_per_turn': 12000, 'embedding_drift_delta_max': 0.04, 'embedding_model_version_pinned': True, 'rag_vs_finetune_tco_gated': True, 'reranked_top_k_max': 3, 'slm_cascade_route_pct_min': 78.0, 'vector_acl_prefilter_enforced': True}


class TestLS263Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"AITCOM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "ai_context_rag_tco_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "ai_context_rag_tco_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-tco", "ENTERPRISE_HYBRID_RAG", "100000", "20", "10"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"AITCOM{i:03d}"
        setattr(TestLS263Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestLS263Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestLS263Mini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestLS263Mini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario("ENTERPRISE_HYBRID_RAG", a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
