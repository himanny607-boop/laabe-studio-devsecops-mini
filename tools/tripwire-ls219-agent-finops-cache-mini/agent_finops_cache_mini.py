#!/usr/bin/env python3
"""LS-219 MIT Mini: AI Coding Agent Token Cost Governor & Prompt-Cache Validator (8 Rules)."""
from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path
from typing import Any, Callable


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("AFNM001", "CRITICAL", "Per-session token cap <= 250,000", lambda c: int(c.get("max_session_tokens", 9999999)) <= 250000),
    Rule("AFNM002", "CRITICAL", "Daily per-dev USD cap <= $50", lambda c: float(c.get("daily_dev_budget_usd", 999)) <= 50.0),
    Rule("AFNM003", "CRITICAL", "Monthly org hard-stop breaker enabled", lambda c: bool(c.get("monthly_hard_stop_enabled"))),
    Rule("AFNM004", "HIGH", "Prompt caching enabled", lambda c: bool(c.get("prompt_cache_enabled"))),
    Rule("AFNM005", "HIGH", "Prompt cache hit ratio >= 60%", lambda c: float(c.get("prompt_cache_hit_ratio", 0.0)) >= 0.60),
    Rule("AFNM006", "HIGH", "Consecutive tool-call loop cap <= 25", lambda c: int(c.get("max_consecutive_tool_calls", 999)) <= 25),
    Rule("AFNM007", "HIGH", "Multi-tier model routing enabled", lambda c: bool(c.get("model_tier_routing_enabled"))),
    Rule("AFNM008", "HIGH", "Prompts redacted in FinOps cost logs", lambda c: bool(c.get("redact_prompts_in_cost_logs"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def check_session(inp: int, cached: int, out_tok: int, budget_usd: float, tool_calls: int) -> dict[str, Any]:
    if inp <= 0 or cached < 0 or out_tok < 0 or budget_usd <= 0:
        return {"allowed": False, "reason": "invalid_inputs", "total_usd": 0.0, "cache_hit_ratio": 0.0}
    eff_cached = min(inp, cached)
    uncached = inp - eff_cached
    total_usd = round((uncached / 1e6) * 3.0 + (eff_cached / 1e6) * 0.30 + (out_tok / 1e6) * 15.0, 6)
    ratio = round(eff_cached / float(inp), 4)
    allowed = inp <= 250000 and total_usd <= budget_usd and tool_calls <= 25 and ratio >= 0.60
    return {
        "allowed": allowed,
        "total_usd": total_usd,
        "cache_hit_ratio": ratio,
        "tool_calls": tool_calls,
        "budget_usd": budget_usd,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LS-219 MIT Mini: AI Coding Agent FinOps Validator")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--check-session", nargs=5, metavar=("IN", "CACHED", "OUT", "BUDGET", "TOOLS"))
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.check_session:
        a, b, c, d, e = args.check_session
        print(json.dumps(check_session(int(a), int(b), int(c), float(d), int(e)), indent=2))
        return 0
    if args.audit:
        cfg = json.loads(Path(args.audit).read_text(encoding="utf-8"))
        f = audit_config(cfg)
        print(json.dumps({"findings": f, "score": max(0, 100 - len(f) * 12)}, indent=2))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
