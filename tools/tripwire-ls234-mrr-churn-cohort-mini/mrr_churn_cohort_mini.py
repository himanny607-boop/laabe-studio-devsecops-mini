#!/usr/bin/env python3
"""LS-234 MIT Mini — SaaS MRR/ARR & Churn Cohort Analytics Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[int, float]] = {
    "STRIPE_B2B_PLG_MONTHLY": (290, 112.0),
    "STRIPE_B2B_ANNUAL_INVOICE": (80, 118.0),
    "STRIPE_PROSUMER_LOW_ARPU": (290, 94.0),
    "STRIPE_USAGE_HYBRID_AI": (290, 124.0),
    "PADDLE_GLOBAL_SAAS_MOR": (500, 108.0),
    "PADDLE_ANNUAL_ENTERPRISE": (450, 116.0),
    "LEMONSQUEEZY_DEVTOOL_MOR": (500, 104.0),
    "LEMONSQUEEZY_SEAT_TEAM": (500, 110.0),
    "STRIPE_ACH_HIGH_ACV": (80, 120.0),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("MRRCM001", "CRITICAL", "Annual & quarterly plans amortized monthly (12/3 divisors)", lambda c: bool(c.get("annual_plan_amortized_monthly"))),
    Rule("MRRCM002", "CRITICAL", "VAT/GST/MoR sales tax excluded from Net MRR", lambda c: bool(c.get("sales_tax_excluded_from_mrr"))),
    Rule("MRRCM003", "CRITICAL", "Recurring coupon discounts deducted from MRR", lambda c: bool(c.get("discounts_netted_from_mrr"))),
    Rule("MRRCM004", "CRITICAL", "Past-due grace window <= 14 days before churn classification", lambda c: int(c.get("past_due_grace_days_max", 99)) <= 14),
    Rule("MRRCM005", "HIGH", "Zero-$0 free trials excluded from Paid MRR", lambda c: bool(c.get("free_trials_excluded_from_mrr"))),
    Rule("MRRCM006", "HIGH", "Refunds & chargebacks deducted from cohort Net MRR", lambda c: bool(c.get("refunds_chargebacks_deducted"))),
    Rule("MRRCM007", "HIGH", "Monthly cohort NRR & GRR tracked per signup vintage", lambda c: bool(c.get("cohort_nrr_grr_tracked"))),
    Rule("MRRCM008", "HIGH", "SHA-256 tamper seal generated on monthly MRR pack", lambda c: bool(c.get("mrr_pack_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_cohort(profile: str, start_mrr: float, exp_mrr: float, churn_mrr: float) -> dict[str, Any]:
    fee_bps, target_nrr = PROFILES.get(profile.upper(), (290, 110.0))
    s = max(1.0, float(start_mrr))
    end = max(0.0, s + float(exp_mrr) - float(churn_mrr))
    nrr = (end / s) * 100.0
    sha = hashlib.sha256(f"{profile.upper()}:{s:.2f}:{end:.2f}:{nrr:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "ending_mrr_usd": round(end, 2),
        "ending_arr_usd": round(end * 12.0, 2),
        "nrr_pct": round(nrr, 2),
        "target_nrr_pct": target_nrr,
        "psp_fee_bps": fee_bps,
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-234 MIT Mini — SaaS MRR/ARR & Churn Cohort Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-cohort", nargs=4, metavar=("PROFILE", "START", "EXP", "CHURN"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.analyze_cohort:
        pr, s, e, c = args.analyze_cohort
        print(json.dumps(analyze_cohort(pr, float(s), float(e), float(c)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
