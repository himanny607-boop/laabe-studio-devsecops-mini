#!/usr/bin/env python3
"""Product95 MIT Mini — US SaaS Landing Page, Pricing & Upsell CRO Validator."""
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
    Rule("CROMM001", "CRITICAL", "5-second outcome-first H1 & primary CTA above fold", lambda c: bool(c.get("above_fold_5s_clarity"))),
    Rule("CROMM002", "CRITICAL", "3-tier pricing matrix with high-anchor Pro tier", lambda c: bool(c.get("three_tier_pricing_anchored"))),
    Rule("CROMM003", "CRITICAL", "Checkout form <= 4 fields with instant delivery", lambda c: int(c.get("checkout_fields_max", 99)) <= 4),
    Rule("CROMM004", "CRITICAL", "Post-purchase receipt or 1-click upsell bridge present", lambda c: bool(c.get("post_purchase_upsell_present"))),
    Rule("CROMM005", "CRITICAL", "30-day risk reversal guarantee placed near CTA", lambda c: bool(c.get("risk_reversal_near_cta"))),
    Rule("CROMM006", "HIGH", "Mobile LCP <= 2.5s with zero blocking external CDNs", lambda c: float(c.get("mobile_lcp_seconds_max", 99.0)) <= 2.5),
    Rule("CROMM007", "HIGH", "Annual plan prepay discount >= 17%", lambda c: float(c.get("annual_discount_pct", 0.0)) >= 17.0),
    Rule("CROMM008", "HIGH", "SHA-256 tamper seal generated on CRO experiment ledger", lambda c: bool(c.get("cro_ledger_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_cro(visitors: float, base_cvr_pct: float, lift_pct: float, aov_usd: float, upsell_take_pct: float = 20.0) -> dict[str, Any]:
    vis = max(100.0, float(visitors))
    cvr = max(0.1, float(base_cvr_pct)) / 100.0
    lft = max(0.0, float(lift_pct)) / 100.0
    aov = max(1.0, float(aov_usd))
    up = min(100.0, max(0.0, float(upsell_take_pct))) / 100.0
    base_rev = vis * cvr * aov
    proj_rev = vis * cvr * (1.0 + lft) * (aov + up * 29.0)
    lift = max(0.0, proj_rev - base_rev)
    sha = hashlib.sha256(f"{vis:.0f}:{cvr:.4f}:{lift:.2f}".encode()).hexdigest()
    return {
        "baseline_monthly_rev_usd": round(base_rev, 2),
        "projected_monthly_rev_usd": round(proj_rev, 2),
        "monthly_revenue_lift_usd": round(lift, 2),
        "annual_revenue_lift_usd": round(lift * 12.0, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product95 MIT Mini — SaaS CRO & Upsell Lift Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-cro", nargs=4, metavar=("VISITORS", "BASE_CVR", "LIFT_PCT", "AOV_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.estimate_cro:
        v, cv, lf, av = args.estimate_cro
        print(json.dumps(estimate_cro(float(v), float(cv), float(lf), float(av)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
