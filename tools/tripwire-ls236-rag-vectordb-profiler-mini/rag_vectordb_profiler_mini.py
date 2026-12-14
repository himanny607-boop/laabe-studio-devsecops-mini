#!/usr/bin/env python3
"""LS-236 MIT Mini — AI RAG Vector DB Hallucination, Latency & Cost Profiler."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[float, float, int, float]] = {
    "PINECONE_SERVERLESS_1536": (20.5, 8.2, 48, 96.5),
    "PINECONE_POD_P2_1536": (140.0, 0.0, 24, 97.2),
    "PGVECTOR_HNSW_FP32_1536": (38.0, 2.5, 62, 96.0),
    "PGVECTOR_HNSW_HALFVEC_1536": (19.0, 1.8, 39, 95.8),
    "PGVECTOR_IVFFLAT_UNOPTIMIZED": (34.0, 4.2, 145, 84.0),
    "QDRANT_HNSW_INT8_1536": (14.0, 1.5, 22, 95.6),
    "QDRANT_BINARY_QUANT_3072": (7.5, 1.1, 14, 93.8),
    "QDRANT_HYBRID_BM25_RRF": (12.0, 1.9, 34, 98.4),
    "PGVECTOR_BM25_HYBRID_RERANK": (16.0, 3.0, 78, 98.6),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("RAGVM001", "CRITICAL", "Minimum similarity cutoff >= 0.72 before LLM call", lambda c: float(c.get("min_similarity_threshold", 0.0)) >= 0.72),
    Rule("RAGVM002", "CRITICAL", "Abstain fallback enabled when grounded chunks == 0", lambda c: bool(c.get("abstain_on_empty_context"))),
    Rule("RAGVM003", "CRITICAL", "Hybrid BM25 + dense vector retrieval enabled", lambda c: bool(c.get("hybrid_bm25_dense_enabled"))),
    Rule("RAGVM004", "CRITICAL", "Tenant namespace metadata filter enforced on every query", lambda c: bool(c.get("tenant_namespace_filter_enforced"))),
    Rule("RAGVM005", "CRITICAL", "PII & secret redaction applied prior to embedding", lambda c: bool(c.get("pii_redacted_before_embed"))),
    Rule("RAGVM006", "HIGH", "Vector query p95 latency <= 80 ms", lambda c: float(c.get("vector_p95_latency_ms", 999.0)) <= 80.0),
    Rule("RAGVM007", "HIGH", "Scalar INT8/FP16 vector quantization active", lambda c: bool(c.get("vector_quantization_enabled"))),
    Rule("RAGVM008", "HIGH", "SHA-256 tamper seal generated on RAG profiler pack", lambda c: bool(c.get("rag_audit_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def profile_rag(profile: str, vectors_m: float, queries_m: float, cache_hit_pct: float = 30.0) -> dict[str, Any]:
    st_r, qr_r, p95_ms, recall = PROFILES.get(profile.upper(), (14.0, 1.5, 22, 95.6))
    hit = min(0.9, max(0.0, float(cache_hit_pct) / 100.0))
    monthly = max(0.1, vectors_m) * st_r + max(0.01, queries_m) * (1.0 - hit) * qr_r
    sha = hashlib.sha256(f"{profile.upper()}:{vectors_m:.2f}:{queries_m:.2f}:{monthly:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "effective_p95_ms": round(p95_ms * (1.0 - hit * 0.65), 1),
        "recall_pct": recall,
        "monthly_cost_usd": round(monthly, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-236 MIT Mini — AI RAG Vector DB Profiler")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--profile-rag", nargs=4, metavar=("PROFILE", "VECTORS_M", "QUERIES_M", "CACHE_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.profile_rag:
        pr, vm, qm, ch = args.profile_rag
        print(json.dumps(profile_rag(pr, float(vm), float(qm), float(ch)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
