#!/usr/bin/env python3
"""Product91 MIT Mini: US Freelancer & Agency Pricing, Margin & Proposal Validator (8 Rules)."""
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
    Rule("PRCGM001", "CRITICAL", "Minimum 50% upfront deposit enforced before sprint kickoff", lambda c: int(c.get("upfront_deposit_pct", 0)) >= 50),
    Rule("PRCGM002", "CRITICAL", "IP transfer strictly gated on 100% receipt of payment", lambda c: bool(c.get("ip_transfer_on_full_payment"))),
    Rule("PRCGM003", "CRITICAL", "Target project gross margin >= 55% after delivery cost", lambda c: float(c.get("gross_margin_pct", 0.0)) >= 55.0),
    Rule("PRCGM004", "CRITICAL", "3-tier Good/Better/Best pricing presented in proposals", lambda c: int(c.get("proposal_tier_count", 0)) >= 3),
    Rule("PRCGM005", "HIGH", "Out-of-scope firewall & revision cap (<= 2 rounds) in SOW", lambda c: bool(c.get("out_of_scope_exclusions_listed")) and 0 < int(c.get("included_revision_rounds", 99)) <= 2),
    Rule("PRCGM006", "HIGH", "Net payment terms <= 15 days with late fee & work-pause", lambda c: 0 < int(c.get("net_payment_days", 999)) <= 15 and bool(c.get("late_fee_work_pause_clause"))),
    Rule("PRCGM007", "CRITICAL", "Limitation of liability capped at 3 months paid fees", lambda c: bool(c.get("liability_cap_3mo_fees"))),
    Rule("PRCGM008", "HIGH", "Effective hourly rate >= $125/hr & >= 15% risk buffer", lambda c: float(c.get("effective_hourly_rate_usd", 0.0)) >= 125.0 and float(c.get("risk_buffer_pct", 0.0)) >= 15.0),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_pricing(hours: float, cost_rate_usd: float = 65.0, target_margin_pct: float = 65.0, buffer_pct: float = 20.0) -> dict[str, Any]:
    bh = round(max(1.0, float(hours)) * (1.0 + max(0.0, float(buffer_pct)) / 100.0), 2)
    direct = round(bh * max(1.0, float(cost_rate_usd)), 2)
    m = min(90.0, max(10.0, float(target_margin_pct)))
    better = float(int(round((direct / (1.0 - m / 100.0)) / 50.0) * 50))
    good = float(int(round((better * 0.72) / 50.0) * 50))
    best = float(int(round((better * 1.55) / 50.0) * 50))
    profit = round(better - direct, 2)
    return {
        "buffered_hours": bh,
        "direct_cost_usd": direct,
        "tier_good_usd": good,
        "tier_better_usd": better,
        "tier_best_usd": best,
        "gross_profit_usd": profit,
        "gross_margin_pct": round((profit / better) * 100.0, 2) if better > 0 else 0.0,
        "effective_hourly_rate_usd": round(better / bh, 2),
        "deposit_50pct_usd": round(better * 0.50, 2),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Product91 MIT Mini: Freelancer & Agency Pricing & Contract Validator")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--estimate-pricing", nargs=3, metavar=("HOURS", "COST_RATE", "MARGIN_PCT"))
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.estimate_pricing:
        h, cr, mg = map(float, args.estimate_pricing)
        print(json.dumps(estimate_pricing(h, cr, mg), indent=2))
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
