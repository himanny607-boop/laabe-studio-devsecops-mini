#!/usr/bin/env python3
"""LS-263 MIT Mini — 2027 Enterprise AI Context-Window, Embedding Drift & Fine-Tune vs RAG TCO Cost Optimizer Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "ENTERPRISE_HYBRID_RAG": [
        "BM25-Plus-Dense-Rerank-RAG",
        0.52,
        146000,
        52.0
    ],
    "PROMPT_CACHE_CONTEXT_WINDOW": [
        "Prefix-KV-Prompt-Cache-75Pct",
        0.54,
        158000,
        54.0
    ],
    "EMBEDDING_DRIFT_GUARD": [
        "Cosine-Centroid-Drift-Monitor",
        0.48,
        114000,
        48.0
    ],
    "FINE_TUNE_SLM_DISTILL": [
        "8B-LoRA-Distilled-Task-Router",
        0.55,
        168000,
        55.0
    ],
    "MULTI_MODEL_SEMANTIC_ROUTER": [
        "Cheap-First-Cascade-Router",
        0.53,
        148000,
        53.0
    ],
    "RERANKER_TOPK_PRUNING": [
        "CrossEncoder-Top5-Chunk-Prune",
        0.49,
        122000,
        49.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('AITCOM001', 'CRITICAL', 'Pin static system instructions & tool schemas first to sustain >= 60% prompt cache hit rate', lambda c: float(c.get('prompt_cache_hit_pct_min', 0)) >= 60.0),
    Rule('AITCOM002', 'CRITICAL', 'Enforce hard retrieved context cap <= 24,000 tokens per turn unless justified by eval', lambda c: 0 < int(c.get('max_context_tokens_per_turn', 999999)) <= 24000),
    Rule('AITCOM003', 'CRITICAL', 'Monitor weekly query-vs-corpus cosine centroid drift <= 0.08 threshold', lambda c: 0 < float(c.get('embedding_drift_delta_max', 999999)) <= 0.08),
    Rule('AITCOM004', 'CRITICAL', 'Pin exact embedding model + dimension version in vector index metadata', lambda c: bool(c.get('embedding_model_version_pinned'))),
    Rule('AITCOM005', 'CRITICAL', 'Run TCO break-even gate before fine-tuning when knowledge churn > 1x/week', lambda c: bool(c.get('rag_vs_finetune_tco_gated'))),
    Rule('AITCOM006', 'CRITICAL', 'Prune initial top-40 retrieval down to <= 6 reranked chunks before LLM call', lambda c: 0 < int(c.get('reranked_top_k_max', 999999)) <= 6),
    Rule('AITCOM007', 'CRITICAL', 'Route >= 65% of deterministic classification/extraction calls to small models', lambda c: float(c.get('slm_cascade_route_pct_min', 0)) >= 65.0),
    Rule('AITCOM008', 'CRITICAL', 'Push tenant/RBAC metadata filter into vector search pre-filter (zero post-leak)', lambda c: bool(c.get('vector_acl_prefilter_enforced')))
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    key = profile.strip().upper()
    if key not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[key]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.04 * f1) + (b * 18.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{key}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": key, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-263 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-tco", nargs=4, metavar=('PROFILE', 'DAILY_QUERIES', 'AVG_CONTEXT_KTOK', 'DRIFT_WASTE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_tco")
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
