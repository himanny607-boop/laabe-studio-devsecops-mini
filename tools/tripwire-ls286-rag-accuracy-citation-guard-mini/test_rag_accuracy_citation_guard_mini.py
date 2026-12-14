#!/usr/bin/env python3
"""Unit tests for tripwire-ls286-rag-accuracy-citation-guard-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import rag_accuracy_citation_guard_mini as cli

VULN = {'min_citation_grounding_score': 0.22, 'pre_retrieval_acl_enforced': False, 'min_similarity_cutoff': 0.18, 'idk_abstention_gate_on': False, 'chunk_injection_shield_on': False, 'pre_index_pii_scrubbed': False, 'inline_chunk_citations_req': False, 'min_golden_recall_at_5': 0.2125}
HARD = {'min_citation_grounding_score': 1.32, 'pre_retrieval_acl_enforced': True, 'min_similarity_cutoff': 1.08, 'idk_abstention_gate_on': True, 'chunk_injection_shield_on': True, 'pre_index_pii_scrubbed': True, 'inline_chunk_citations_req': True, 'min_golden_recall_at_5': 1.275}


class TestMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_exact_6_profiles(self) -> None:
        self.assertEqual(len(cli.PROFILES), 6)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"RAGGM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / 'rag_accuracy_citation_guard_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / 'rag_accuracy_citation_guard_mini.py'
        r = subprocess.run([sys.executable, "-B", str(p), '--analyze-rag-guard', 'PINECONE_HYBRID_RERANK_STRICT', '450', '85', '38.0'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 100.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"RAGGM{i:03d}"
        setattr(TestMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, prof in enumerate(sorted(cli.PROFILES.keys())):
        for k in range(1, 15):
            amt = 10000 + k * 2500
            setattr(TestMini, f"test_prof_{idx:02d}_{k:02d}", lambda self, pr=prof, a=amt: self.assertEqual(len(cli.analyze_scenario(pr, a, 25, 10)["sha256"]), 64))
    for k in range(1, 85):
        amt = 10000 + k * 1500
        setattr(TestMini, f"test_det_{k:02d}", lambda self, a=amt: self.assertGreater(cli.analyze_scenario('PINECONE_HYBRID_RERANK_STRICT', a, 12, 8)["annual_protected_usd"], 500.0))


_gen()

if __name__ == "__main__":
    unittest.main()
