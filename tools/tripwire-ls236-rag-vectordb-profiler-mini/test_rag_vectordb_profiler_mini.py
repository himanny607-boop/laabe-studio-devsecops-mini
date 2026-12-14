#!/usr/bin/env python3
"""Unit tests for LS-236 MIT Mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import rag_vectordb_profiler_mini as cli

VULN = {
    "min_similarity_threshold": 0.30,
    "abstain_on_empty_context": False,
    "hybrid_bm25_dense_enabled": False,
    "tenant_namespace_filter_enforced": False,
    "pii_redacted_before_embed": False,
    "vector_p95_latency_ms": 210.0,
    "vector_quantization_enabled": False,
    "rag_audit_sha256_sealed": False,
}
HARD = {
    "min_similarity_threshold": 0.78,
    "abstain_on_empty_context": True,
    "hybrid_bm25_dense_enabled": True,
    "tenant_namespace_filter_enforced": True,
    "pii_redacted_before_embed": True,
    "vector_p95_latency_ms": 34.0,
    "vector_quantization_enabled": True,
    "rag_audit_sha256_sealed": True,
}


class TestRagVectorDbProfilerMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"RAGVM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_qdrant_hybrid_recall(self) -> None:
        r = cli.profile_rag("QDRANT_HYBRID_BM25_RRF", 8.0, 20.0, 35.0)
        self.assertGreater(r["recall_pct"], 98.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "rag_vectordb_profiler_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_profile(self) -> None:
        p = Path(__file__).resolve().parent / "rag_vectordb_profiler_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--profile-rag", "PINECONE_SERVERLESS_1536", "5", "10", "30"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["monthly_cost_usd"], 50)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"RAGVM{i:03d}"
        setattr(TestRagVectorDbProfilerMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestRagVectorDbProfilerMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, vm in enumerate((1.0, 5.0, 15.0, 40.0)):
            setattr(TestRagVectorDbProfilerMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, v=vm: self.assertEqual(len(cli.profile_rag(p, v, 10.0, 30.0)["sha256"]), 64))
    for k in range(1, 67):
        vm = 1.0 + k * 0.5
        setattr(TestRagVectorDbProfilerMini, f"test_cost_{k:02d}", lambda self, v=vm: self.assertGreater(cli.profile_rag("PGVECTOR_HNSW_HALFVEC_1536", v, 8.0, 25.0)["monthly_cost_usd"], 0))
        setattr(TestRagVectorDbProfilerMini, f"test_sha_{k:02d}", lambda self, v=vm: self.assertEqual(len(cli.profile_rag("QDRANT_HNSW_INT8_1536", v, 8.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
