#!/usr/bin/env python3
"""LlmMargin Mini (LS-305 Companion) — Open-Source MIT Companion to LS-305 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "ANTHROPIC_EPHEMERAL_CACHE_90PCT": [
        "Claude-CacheControl-90Pct-Read-Cut",
        0.72,
        345000,
        72.0
    ],
    "OPENAI_PROMPT_PREFIX_PINNING": [
        "Static-Prefix-First-50Pct-AutoCache",
        0.68,
        296000,
        68.0
    ],
    "GEMINI_CONTEXT_CACHE_TTL_OPT": [
        "Gemini-Explicit-Context-Cache-75Pct",
        0.69,
        308000,
        69.0
    ],
    "BATCH_API_50PCT_ASYNC_OFFLOAD": [
        "24h-Async-Batch-50Pct-Discount-Queue",
        0.67,
        288000,
        67.0
    ],
    "CASCADE_ROUTER_SMALL_TO_FRONTIER": [
        "Route-70Pct-To-Flash-Mini-Haiku",
        0.75,
        390000,
        75.0
    ],
    "SEMANTIC_VECTOR_CACHE_HIT_35PCT": [
        "Cosine-0.96-Redis-Semantic-Hit",
        0.66,
        274000,
        66.0
    ]
}
RULES = [
    ('LLMRM001', 'CRITICAL', 'Static Prefix First for Cache Hit', 'Place static system prompts, tools, and shared docs BEFORE dynamic timestamps/user vars to maximize KV prefix cache', lambda c: bool(c.get('static_prefix_ordered'))),
    ('LLMRM002', 'CRITICAL', 'Prompt Cache Hit Ratio >= 55% Floor', 'Achieve >= 55% cached-input token hit rate across multi-turn agents, RAG, and coding assistants', lambda c: float(c.get('min_cache_hit_ratio_pct', 0)) >= 55.0),
    ('LLMRM003', 'CRITICAL', 'Smart Cascade Model Routing Active', 'Route simple classification, extraction, and triage to Flash/Mini/Haiku; reserve Frontier models for complex reasoning', lambda c: bool(c.get('cascade_model_router_on'))),
    ('LLMRM004', 'CRITICAL', 'Async Batch-API 50% Offload On', 'Route non-realtime evals, nightly summaries, enrichment, and bulk indexing to 50%-off Async Batch APIs', lambda c: bool(c.get('async_batch_offload_on'))),
    ('LLMRM005', 'CRITICAL', 'Per-Tenant AI COGS & Margin >= 70%', 'Track token COGS per customer/feature and enforce AI SaaS gross margin >= 70% with abuse rate caps', lambda c: float(c.get('min_ai_gross_margin_pct', 0)) >= 70.0),
    ('LLMRM006', 'CRITICAL', 'Thinking / Reasoning Token Budget Cap', 'Enforce `max_completion_tokens` and tiered `reasoning_effort` budgets per endpoint', lambda c: bool(c.get('reasoning_budget_capped'))),
    ('LLMRM007', 'CRITICAL', 'Client-Disconnect Stream Abort On', 'Cancel upstream LLM streaming connections immediately when downstream HTTP/SSE clients disconnect', lambda c: bool(c.get('stream_abort_on_disconnect'))),
    ('LLMRM008', 'CRITICAL', 'Hard Max-Tokens & Loop Circuit Breaker', 'Cap retries <= 2 with exponential jitter and block runaway agentic loops exceeding per-run cost ceiling', lambda c: bool(c.get('retry_loop_circuit_breaker_on'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(0.01, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='LlmMargin Mini (LS-305 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-llm-margin', nargs=4, metavar=('PROFILE', 'MONTHLY_LLM_SPEND_USD', 'CACHE_ELIGIBLE_PCT', 'ASYNC_BATCH_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_llm_margin')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
