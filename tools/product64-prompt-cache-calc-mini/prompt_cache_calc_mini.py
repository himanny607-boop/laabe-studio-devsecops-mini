#!/usr/bin/env python3
"""PromptCacheCalc Mini — Open-Source 3-Model Prompt Caching Savings Estimator (MIT)."""
from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Any, Dict, List, Optional

MODELS: Dict[str, Dict[str, float]] = {
    "claude-sonnet-4": {"input": 3.0, "output": 15.0, "cache_read": 0.30, "cache_write": 3.75},
    "claude-haiku-4": {"input": 0.80, "output": 4.0, "cache_read": 0.08, "cache_write": 1.00},
    "gpt-4.1": {"input": 2.0, "output": 8.0, "cache_read": 0.50, "cache_write": 2.00},
}

SAMPLE_PROMPTS: List[Dict[str, str]] = [
    {"id": "SAMPLE-01", "title": "First-Error Stack Trace Isolator", "prompt": "Isolate the earliest causal frame before proposing a minimal patch and offline regression test."},
    {"id": "SAMPLE-02", "title": "EXPLAIN ANALYZE Bottleneck Surgeon", "prompt": "Analyze EXPLAIN (ANALYZE, BUFFERS) for seq scans and propose composite index column ordering."},
    {"id": "SAMPLE-03", "title": "BOLA / IDOR Authorization Matrix Check", "prompt": "Verify object-level tenant authorization on every route with file:line references."},
]


def estimate_savings(
    *,
    model: str = "claude-sonnet-4",
    prefix_tokens: int = 16000,
    dynamic_tokens: int = 1000,
    output_tokens: int = 600,
    turns: int = 20,
    hit_rate: float = 0.85,
    sessions: int = 80,
) -> Dict[str, Any]:
    if model not in MODELS:
        raise ValueError(f"Unsupported model: {model}")
    if prefix_tokens < 0 or dynamic_tokens < 0 or output_tokens < 0 or turns < 1 or sessions < 1 or not (0.0 <= hit_rate <= 1.0):
        raise ValueError("Invalid parameters")
    m = MODELS[model]
    uncached = ((prefix_tokens + dynamic_tokens) * turns * m["input"] + output_tokens * turns * m["output"]) / 1e6 * sessions
    sub = max(0, turns - 1)
    hits = sub * hit_rate
    misses = 1.0 + sub * (1.0 - hit_rate)
    cached = ((misses * prefix_tokens * m["cache_write"] + hits * prefix_tokens * m["cache_read"] + dynamic_tokens * turns * m["input"] + output_tokens * turns * m["output"]) / 1e6) * sessions
    savings = uncached - cached
    pct = (savings / uncached * 100.0) if uncached > 0 else 0.0
    break_even = 1 + math.ceil(max(0.0, m["cache_write"] - m["input"]) / max(1e-9, m["input"] - m["cache_read"]))
    return {
        "model": model,
        "uncached_monthly_usd": round(uncached, 4),
        "cached_monthly_usd": round(cached, 4),
        "monthly_savings_usd": round(savings, 4),
        "savings_pct": round(pct, 2),
        "break_even_turns": break_even,
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="prompt_cache_calc_mini.py")
    p.add_argument("--model", default="claude-sonnet-4", choices=sorted(MODELS.keys()))
    p.add_argument("--prefix-tokens", type=int, default=16000)
    p.add_argument("--turns", type=int, default=20)
    p.add_argument("--hit-rate", type=float, default=0.85)
    p.add_argument("--sessions", type=int, default=80)
    p.add_argument("--sample-prompts", action="store_true")
    args = p.parse_args(argv)
    if args.sample_prompts:
        print(json.dumps(SAMPLE_PROMPTS, indent=2))
        return 0
    print(json.dumps(estimate_savings(model=args.model, prefix_tokens=args.prefix_tokens, turns=args.turns, hit_rate=args.hit_rate, sessions=args.sessions), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
