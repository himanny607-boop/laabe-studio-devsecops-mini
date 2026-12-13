#!/usr/bin/env python3
"""AgentSecFinOps Mini — MIT Open-Source Companion for LS-160 ($29 160th Edition).

Zero-dependency offline validator checking 8 core rules (ASFM001-ASFM008) across
Claude Code / Cursor / Codex / MCP configs + quick monthly AI coding ROI estimator.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"


@dataclasses.dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    category: str
    title: str
    remediation: str


RULES: Tuple[MiniRule, ...] = (
    MiniRule("ASFM001", "critical", "security", "Unpinned MCP package via npx/uvx",
             "Pin exact semantic version and integrity hash for all MCP packages."),
    MiniRule("ASFM002", "critical", "security", "Auto-approve / permission bypass enabled",
             "Disable dangerously-skip-permissions and autoApprove: true."),
    MiniRule("ASFM003", "critical", "security", "Wildcard shell or tool allowlist",
             "Replace Bash(*) or allowedTools: ['*'] with scoped read/test tools."),
    MiniRule("ASFM004", "high", "security", "Plaintext HTTP non-localhost MCP endpoint",
             "Use https:// with TLS 1.3 for all remote MCP servers."),
    MiniRule("ASFM005", "high", "finops", "Missing or zero USD budget cap",
             "Configure explicit max_budget_usd and daily_budget_usd caps."),
    MiniRule("ASFM006", "high", "finops", "Prompt caching explicitly disabled",
             "Enable prompt_caching: true to capture 60-90% input token discounts."),
    MiniRule("ASFM007", "medium", "finops", "Unbounded max_turns or runaway retry cap",
             "Cap max_turns <= 40 and max_retries <= 4 with exponential backoff."),
    MiniRule("ASFM008", "medium", "finops", "Full-file edit mode or disabled model tiering",
             "Use unified_diff edits and tiered model routing for lint/test tasks."),
)

RULE_MAP = {r.rule_id: r for r in RULES}

PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("ASFM001", re.compile(r"\b(?:npx|uvx)\b[^\n]*(?:-y|--yes)[^\n]*@[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+(?![A-Za-z0-9_.\-]|[@=]\d+\.\d+)|\b(?:npx|uvx)\b[^\n]*@latest\b", re.I)),
    ("ASFM002", re.compile(r"(?:dangerously-skip-permissions|--yolo\b|\"?autoApprove\"?\s*[:=]\s*true|\"?approval_policy\"?\s*[:=]\s*['\"]?never['\"]?)", re.I)),
    ("ASFM003", re.compile(r"(?:Bash\(\*\)|\"?allowedTools\"?\s*[:=]\s*\[\s*['\"]\*['\"]\s*\])", re.I)),
    ("ASFM004", re.compile(r"http://(?!localhost\b|127\.0\.0\.1\b)[A-Za-z0-9.\-:/]+(?:mcp|sse|agent)", re.I)),
    ("ASFM005", re.compile(r"\"?(?:max_budget_usd|daily_budget_usd)\"?\s*[:=]\s*(?:0(?:\.0+)?|null|unlimited)\b", re.I)),
    ("ASFM006", re.compile(r"\"?prompt_caching\"?\s*[:=]\s*false", re.I)),
    ("ASFM007", re.compile(r"(?:\"?max_turns\"?\s*[:=]\s*(?:0|unlimited|[7-9]\d|\d{3,})\b|\"?max_retries\"?\s*[:=]\s*(?:unlimited|1[1-9]|[2-9]\d)\b)", re.I)),
    ("ASFM008", re.compile(r"(?:\"?edit_mode\"?\s*[:=]\s*['\"]?full_file['\"]?|\"?model_tiering\"?\s*[:=]\s*false)", re.I)),
)


def audit_text(text: str, filename: str = "<memory>") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for rid, pat in PATTERNS:
        m = pat.search(text)
        if m:
            line_no = text.count("\n", 0, m.start()) + 1
            r = RULE_MAP[rid]
            findings.append({
                "rule_id": r.rule_id,
                "severity": r.severity,
                "category": r.category,
                "title": r.title,
                "file": filename,
                "line": line_no,
                "remediation": r.remediation,
            })
    return findings


def estimate_monthly_savings(
    seats: int,
    monthly_spend_per_seat_usd: float,
    cache_hit_ratio: float = 0.75,
    fast_tier_share: float = 0.55,
) -> Dict[str, Any]:
    if seats <= 0 or monthly_spend_per_seat_usd <= 0:
        raise ValueError("seats and monthly_spend_per_seat_usd must be > 0")
    if not (0.0 <= cache_hit_ratio <= 0.95) or not (0.0 <= fast_tier_share <= 0.95):
        raise ValueError("ratios must be in [0.0, 0.95]")
    baseline = seats * monthly_spend_per_seat_usd
    cache_mult = 1.0 - (cache_hit_ratio * 0.65)
    tier_mult = 1.0 - (fast_tier_share * 0.45)
    optimized = baseline * cache_mult * tier_mult
    saved = max(0.0, baseline - optimized)
    return {
        "seats": seats,
        "baseline_monthly_usd": round(baseline, 2),
        "optimized_monthly_usd": round(optimized, 2),
        "monthly_savings_usd": round(saved, 2),
        "annual_savings_usd": round(saved * 12.0, 2),
        "savings_pct": round((saved / baseline) * 100.0, 2),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="agent_sec_finops_mini")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--scan", help="File path to audit")
    parser.add_argument("--estimate-seats", type=int, help="Estimate FinOps savings for N seats")
    parser.add_argument("--spend-per-seat", type=float, default=180.0)
    args = parser.parse_args(argv)

    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity:8s}] ({r.category}) {r.title}")
        return 0
    if args.estimate_seats:
        print(json.dumps(estimate_monthly_savings(args.estimate_seats, args.spend_per_seat), indent=2))
        return 0
    if args.scan:
        p = Path(args.scan)
        if not p.exists():
            print(f"File not found: {p}", file=sys.stderr)
            return 2
        res = audit_text(p.read_text(encoding="utf-8", errors="ignore"), p.name)
        print(json.dumps({"findings_count": len(res), "findings": res}, indent=2))
        return 1 if res else 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
