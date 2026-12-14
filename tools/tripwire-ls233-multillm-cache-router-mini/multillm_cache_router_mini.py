#!/usr/bin/env python3
"""LS-233 MIT Mini — Multi-LLM Prompt Caching & Fallback Cost Router."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

MODELS: dict[str, tuple[float, float, float]] = {
    "openai/gpt-4o": (2.50, 1.25, 10.00),
    "openai/gpt-4.1-mini": (0.40, 0.10, 1.60),
    "anthropic/claude-sonnet-4": (3.00, 0.30, 15.00),
    "anthropic/claude-3.5-haiku": (0.80, 0.08, 4.00),
    "google/gemini-2.5-pro": (1.25, 0.31, 10.00),
    "google/gemini-2.5-flash": (0.15, 0.0375, 0.60),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("LLMRM001", "CRITICAL", "Static system prefix ordered before dynamic user input", lambda c: bool(c.get("static_prefix_ordered_first"))),
    Rule("LLMRM002", "CRITICAL", "Static prefix >= 1024 tokens for provider cache hits", lambda c: int(c.get("static_prefix_tokens", 0)) >= 1024),
    Rule("LLMRM003", "CRITICAL", "Prompt cache hit ratio >= 60% without dynamic prefix busting", lambda c: float(c.get("cache_hit_ratio_pct", 0.0)) >= 60.0),
    Rule("LLMRM004", "CRITICAL", "Tiered complexity routing active (fast vs frontier models)", lambda c: bool(c.get("tiered_complexity_routing_enabled"))),
    Rule("LLMRM005", "CRITICAL", "Cross-provider fallback chain spans >= 2 AI clouds", lambda c: int(c.get("fallback_provider_count", 0)) >= 2),
    Rule("LLMRM006", "CRITICAL", "Circuit breaker & jittered backoff enabled on 429/529", lambda c: bool(c.get("circuit_breaker_enabled"))),
    Rule("LLMRM007", "CRITICAL", "Per-tenant daily USD cap & max agent loop <= 12 enforced", lambda c: bool(c.get("per_tenant_daily_budget_cap_enabled")) and int(c.get("max_agent_loop_turns", 99)) <= 12),
    Rule("LLMRM008", "HIGH", "Pre-dispatch PII redaction active before external API call", lambda c: bool(c.get("pre_dispatch_pii_redaction_enabled"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def route_cost(base_model: str, opt_model: str, monthly_reqs: int, prefix_tok: int, hit_ratio: float = 0.85) -> dict[str, Any]:
    b_in, _, b_out = MODELS.get(base_model, (3.00, 0.30, 15.00))
    o_in, o_cin, o_out = MODELS.get(opt_model, (0.15, 0.0375, 0.60))
    reqs = max(0, int(monthly_reqs))
    hit = min(0.98, max(0.0, float(hit_ratio)))
    base_usd = (reqs * prefix_tok / 1e6) * b_in + (reqs * 250 / 1e6) * b_out
    opt_usd = (reqs * prefix_tok * hit / 1e6) * o_cin + (reqs * prefix_tok * (1 - hit) / 1e6) * o_in + (reqs * 250 / 1e6) * o_out
    save = max(0.0, base_usd - opt_usd)
    sha = hashlib.sha256(f"{base_model}:{opt_model}:{reqs}:{hit:.2f}:{save:.2f}".encode()).hexdigest()
    return {"monthly_savings_usd": round(save, 2), "annual_savings_usd": round(save * 12.0, 2), "savings_pct": round((save / max(0.01, base_usd)) * 100.0, 1), "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-233 MIT Mini — Multi-LLM Cache & Cost Router")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--route-cost", nargs=5, metavar=("BASE", "OPT", "REQS", "PREFIX_TOK", "HIT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.route_cost:
        b, o, rq, pt, ht = args.route_cost
        print(json.dumps(route_cost(b, o, int(rq), int(pt), float(ht)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
