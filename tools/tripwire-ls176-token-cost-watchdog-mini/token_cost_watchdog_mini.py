#!/usr/bin/env python3
"""TokenCostWatchdog Mini (MIT Open-Source Companion for LS-176 $24).

Zero-dependency Python 3.11+ offline validator checking 8 core AI Agent token cost &
budget circuit-breaker rules (TKCM001-TKCM008) plus multi-model spend/circuit evaluator.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

RATES: dict[str, tuple[float, float, float]] = {
    "claude-sonnet-4": (3.0, 0.30, 15.0),
    "claude-opus-4": (15.0, 1.50, 75.0),
    "claude-haiku-4": (0.80, 0.08, 4.0),
    "gpt-5": (2.5, 0.25, 10.0),
    "gemini-2.5-flash": (0.15, 0.015, 0.60),
}


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    pattern: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("TKCM001", "CRITICAL", "Unbounded agent loop (while True) without max_steps", r"while\s+True\s*:(?!.*max_steps)"),
    MiniRule("TKCM002", "CRITICAL", "Daily USD budget cap disabled or zero", r"""["']?daily_budget_usd["']?\s*[:=]\s*(?:None|null|0|-1)\b"""),
    MiniRule("TKCM003", "CRITICAL", "Missing or unbounded max_tokens", r"""["']?max_tokens["']?\s*[:=]\s*(?:None|null|0)\b"""),
    MiniRule("TKCM004", "HIGH", "Prompt caching explicitly disabled", r"""["']?prompt_caching["']?\s*[:=]\s*(?:False|false)\b"""),
    MiniRule("TKCM005", "HIGH", "Cache-busting timestamp in system prompt prefix", r"system_prompt\s*=\s*f[\"'][^\"']*(?:datetime\.now|time\.time|uuid4)"),
    MiniRule("TKCM006", "HIGH", "Opus flagship model hardcoded for classifier/router", r"""["']?classifier_model["']?\s*[:=]\s*["']claude-opus"""),
    MiniRule("TKCM007", "HIGH", "Budget circuit breaker disabled", r"""["']?circuit_breaker_enabled["']?\s*[:=]\s*(?:False|false)\b"""),
    MiniRule("TKCM008", "MEDIUM", "Duplicate tool-loop guard disabled", r"""["']?loop_guard_enabled["']?\s*[:=]\s*(?:False|false)\b"""),
)


def scan_text(text: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for r in RULES:
        rx = re.compile(r.pattern, re.IGNORECASE)
        for lineno, line in enumerate(text.splitlines(), start=1):
            if rx.search(line):
                hits.append({"rule_id": r.rule_id, "severity": r.severity, "line": lineno, "title": r.title})
    return hits


def evaluate_budget_mini(model: str, input_tokens: int, cached_tokens: int, output_tokens: int, budget_usd: float) -> dict[str, Any]:
    in_p, c_p, out_p = RATES.get(model, (3.0, 0.30, 15.0))
    cached = min(input_tokens, max(0, cached_tokens))
    uncached = max(0, input_tokens - cached)
    cost = round((uncached * in_p + cached * c_p + output_tokens * out_p) / 1_000_000.0, 6)
    action = "TRIP_BREAKER" if cost >= budget_usd else ("DEGRADE_MODEL" if cost >= budget_usd * 0.75 else "ALLOW")
    return {"model": model, "cost_usd": cost, "budget_usd": budget_usd, "action": action}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="TokenCostWatchdog Mini (MIT Companion for LS-176)")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--scan", type=str)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2) if args.json else "\n".join(f"{r.rule_id} [{r.severity}] {r.title}" for r in RULES))
        return 0
    if args.scan:
        hits = scan_text(Path(args.scan).read_text(encoding="utf-8", errors="replace"))
        print(json.dumps({"count": len(hits), "findings": hits}, indent=2))
        return 1 if hits else 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
