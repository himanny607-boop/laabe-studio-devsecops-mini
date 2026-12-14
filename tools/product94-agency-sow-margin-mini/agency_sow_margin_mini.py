#!/usr/bin/env python3
"""Product94 MIT Mini — US B2B Consulting & Agency SOW, SLA & Margin Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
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
    Rule("SOWMM001", "CRITICAL", "Minimum 40% upfront deposit before project kickoff", lambda c: float(c.get("upfront_deposit_pct", 0.0)) >= 40.0),
    Rule("SOWMM002", "CRITICAL", "Explicit written Change-Order clause present", lambda c: bool(c.get("change_order_clause_present"))),
    Rule("SOWMM003", "CRITICAL", "Background IP & agency toolkits carved out", lambda c: bool(c.get("background_ip_carveout_present"))),
    Rule("SOWMM004", "CRITICAL", "IP transfer gated on 100% full payment", lambda c: bool(c.get("ip_transfer_contingent_on_payment"))),
    Rule("SOWMM005", "CRITICAL", "Liability capped to fees paid in prior 12 months", lambda c: bool(c.get("liability_capped_to_fees_paid"))),
    Rule("SOWMM006", "HIGH", "Invoice payment terms Net-15 or shorter", lambda c: int(c.get("payment_terms_net_days", 99)) <= 15),
    Rule("SOWMM007", "CRITICAL", "Target gross margin >= 45% after loaded cost", lambda c: float(c.get("target_gross_margin_pct", 0.0)) >= 45.0),
    Rule("SOWMM008", "HIGH", "SHA-256 tamper seal generated on SOW margin pack", lambda c: bool(c.get("sow_sha256_seal_enabled"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_margin(sow_usd: float, est_hrs: float, cost_hr: float, creep_pct: float = 12.0) -> dict[str, Any]:
    s = max(1.0, float(sow_usd))
    ah = max(1.0, float(est_hrs)) * (1.0 + max(0.0, float(creep_pct)) / 100.0 + 0.10)
    profit = s - ah * max(1.0, float(cost_hr))
    gm = (profit / s) * 100.0
    sha = hashlib.sha256(f"{s:.2f}:{ah:.2f}:{profit:.2f}".encode()).hexdigest()
    return {
        "sow_usd": round(s, 2),
        "gross_profit_usd": round(profit, 2),
        "gross_margin_pct": round(gm, 2),
        "effective_hourly_usd": round(s / ah, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product94 MIT Mini — Agency SOW & Margin Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-margin", nargs=4, metavar=("SOW_USD", "EST_HRS", "COST_HR", "CREEP_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.estimate_margin:
        s, h, c, cr = args.estimate_margin
        print(json.dumps(estimate_margin(float(s), float(h), float(c), float(cr)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
