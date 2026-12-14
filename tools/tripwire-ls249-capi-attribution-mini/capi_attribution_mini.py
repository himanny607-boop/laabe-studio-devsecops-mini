#!/usr/bin/env python3
"""LS-249 MIT Mini — 2027 Stripe, Shopify & Meta CAPI Server-Side Conversion Attribution & Ad Leakage Auditor."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "SHOPIFY_PLUS_DTC": [
        "ShopifyPlus-MetaCAPI",
        0.34
    ],
    "STRIPE_SAAS_PLG": [
        "Stripe-SaaS-CAPI",
        0.38
    ],
    "B2B_LEADGEN_HUBSPOT": [
        "HubSpot-CRM-Offline",
        0.42
    ],
    "SUBSCRIPTION_RECHARGE": [
        "ReCharge-Recurring",
        0.36
    ],
    "HIGH_TICKET_WEBINAR": [
        "Webinar-Stripe-CAPI",
        0.44
    ],
    "MOBILE_APP_SKAN4": [
        "SKAN4-ServerEvent",
        0.4
    ],
    "HEALTH_SUPPLEMENTS_DTC": [
        "Health-DTC-CAPI",
        0.35
    ],
    "BEAUTY_COSMETICS_META": [
        "Beauty-Meta-TikTok",
        0.33
    ],
    "HOME_FITNESS_BRAND": [
        "Fitness-Omnichannel",
        0.31
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('CAPIM001', 'CRITICAL', 'Meta Browser Pixel & Server CAPI share deterministic event_id', lambda c: bool(c.get('event_id_dedup_enabled'))),
    Rule('CAPIM002', 'CRITICAL', 'Meta Event Match Quality (EMQ) Purchase score >= 8.0 / 10', lambda c: float(c.get('emq_purchase_score_min', -1)) >= 8.0),
    Rule('CAPIM003', 'CRITICAL', 'User em/ph/fn/ln normalized & SHA-256 hashed pre-transmission', lambda c: bool(c.get('pii_sha256_normalized'))),
    Rule('CAPIM004', 'CRITICAL', 'Stripe-Signature HMAC verified before firing CAPI Purchase', lambda c: bool(c.get('stripe_webhook_hmac_verified'))),
    Rule('CAPIM005', 'CRITICAL', 'First-party _fbp and _fbc cookies persisted server-side', lambda c: bool(c.get('fbp_fbc_server_persisted'))),
    Rule('CAPIM006', 'CRITICAL', 'Order/Invoice ID idempotency prevents double Purchase firing', lambda c: bool(c.get('purchase_idempotency_enforced'))),
    Rule('CAPIM007', 'CRITICAL', 'Purchase value & currency match net Stripe/Shopify settled amount', lambda c: bool(c.get('net_revenue_value_matched'))),
    Rule('CAPIM008', 'CRITICAL', 'GDPR/CCPA Consent Mode v2 & LDU flags respected server-side', lambda c: bool(c.get('consent_mode_v2_enforced'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    key = profile.upper()
    stack, f1 = PROFILES.get(key, PROFILES['SHOPIFY_PLUS_DTC'])
    a, b, c = max(1.0, float(v1)), max(0.1, float(v2)), max(0.1, float(v3))
    monthly = round((a * 0.04 * f1) + (b * 0.12) + (c * 30.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{key}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode()).hexdigest()
    return {"profile": key, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-249 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-attribution", nargs=4, metavar=('PROFILE', 'MONTHLY_AD_SPEND_USD', 'CONVERSIONS_MO', 'PIXEL_LOSS_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_attribution')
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
