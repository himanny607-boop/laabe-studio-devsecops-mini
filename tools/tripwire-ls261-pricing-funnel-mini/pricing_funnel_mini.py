#!/usr/bin/env python3
"""LS-261 MIT Mini — 2027 Stripe, Shopify & SaaS Multi-Tier Pricing, Seat-Expansion & Upgrade Funnel Revenue Auditor Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "STRIPE_TIERED_SAAS": [
        "Stripe-Good-Better-Best-Ladder",
        0.48,
        98000,
        48.0
    ],
    "SHOPIFY_APP_PLAN_LADDER": [
        "Shopify-App-Tier-Upgrade-Engine",
        0.45,
        91000,
        45.0
    ],
    "SEAT_EXPANSION_B2B": [
        "Per-Seat-Viral-Expansion-Loop",
        0.53,
        142000,
        53.0
    ],
    "GOOD_BETTER_BEST_PLANS": [
        "3-Tier-Anchor-Price-Matrix",
        0.46,
        96000,
        46.0
    ],
    "ANNUAL_LOCK_DEFAULT": [
        "Annual-2MonthsFree-Default-Toggle",
        0.51,
        131000,
        51.0
    ],
    "SELF_SERVE_TO_ENTERPRISE": [
        "PLG-to-Enterprise-SSO-Bridge",
        0.55,
        165000,
        55.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('PRFNM001', 'CRITICAL', 'Enforce 3-tier Good-Better-Best anchor with >= 2.2x Pro-to-Starter spread', lambda c: float(c.get('tier_spread_ratio_min', 0)) >= 2.2),
    Rule('PRFNM002', 'CRITICAL', 'Default pricing toggle to Annual billing with >= 16% savings anchor', lambda c: bool(c.get('annual_toggle_default_enabled'))),
    Rule('PRFNM003', 'CRITICAL', 'Compute exact second-level Stripe proration on mid-cycle seat additions', lambda c: bool(c.get('seat_proration_verified'))),
    Rule('PRFNM004', 'CRITICAL', 'Trigger in-app upgrade modal automatically at 80% seat/quota utilization', lambda c: bool(c.get('quota_80pct_upgrade_modal'))),
    Rule('PRFNM005', 'CRITICAL', 'Eliminate unguarded promo stacking below >= 70% gross margin floor', lambda c: bool(c.get('coupon_margin_floor_enforced'))),
    Rule('PRFNM006', 'CRITICAL', 'Gate SSO/SAML, RBAC & audit logs strictly to Business/Enterprise tier', lambda c: bool(c.get('enterprise_sso_gated_tier'))),
    Rule('PRFNM007', 'CRITICAL', 'Render Stripe/Shopify checkout session redirect within <= 800ms P95', lambda c: 0 < float(c.get('checkout_redirect_ms_max', 999999)) <= 800.0),
    Rule('PRFNM008', 'CRITICAL', 'Target cohort Net Revenue Retention >= 115% via seat & add-on ladders', lambda c: float(c.get('target_cohort_nrr_pct_min', 0)) >= 115.0)
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    key = profile.strip().upper()
    if key not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[key]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.04 * f1) + (b * 18.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{key}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": key, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-261 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-funnel", nargs=4, metavar=('PROFILE', 'MONTHLY_SIGNUPS', 'AVG_ARPA_USD', 'FUNNEL_LEAK_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_funnel")
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
