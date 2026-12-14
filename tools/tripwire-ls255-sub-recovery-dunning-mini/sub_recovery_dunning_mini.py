#!/usr/bin/env python3
"""LS-255 MIT Mini — Stripe, Shopify & SaaS Subscription Recovery, Involuntary Churn & Smart Dunning Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "B2B_SAAS_STRIPE_BILLING": [
        "Stripe-Smart-Retries",
        0.46,
        98000,
        46.0
    ],
    "SHOPIFY_SUBSCRIPTION_DTC": [
        "Shopify-Recharge-Dunning",
        0.44,
        88000,
        44.0
    ],
    "HIGH_TICKET_ANNUAL_B2B": [
        "Annual-ACH-Invoice",
        0.52,
        145000,
        52.0
    ],
    "AI_USAGE_CREDIT_SAAS": [
        "AI-Metered-TopUp",
        0.49,
        112000,
        49.0
    ],
    "EU_PSD2_SCA_HEAVY": [
        "EU-3DS2-Exemption",
        0.43,
        84000,
        43.0
    ],
    "DUNNING_RECOVERY_WAR_ROOM": [
        "Full-Stack-Recovery",
        0.5,
        125000,
        50.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('SUBRM001', 'CRITICAL', 'Enable ML optimal-time Smart Retries instead of fixed-hour loops', lambda c: bool(c.get('smart_retries_ml_enabled'))),
    Rule('SUBRM002', 'CRITICAL', 'Activate Visa/MC Network Tokenization & Card Account Updater', lambda c: bool(c.get('card_account_updater_enabled'))),
    Rule('SUBRM003', 'CRITICAL', 'Send pre-dunning card expiry reminders >= 14 days before billing', lambda c: float(c.get('pre_dunning_expiry_days_min', -1)) >= 14.0),
    Rule('SUBRM004', 'CRITICAL', 'Suppress futile retries on hard declines (stolen/closed/fraud)', lambda c: bool(c.get('hard_decline_suppression_active'))),
    Rule('SUBRM005', 'CRITICAL', 'Provide 1-click 3DS2 SCA off-session recovery link for EU cards', lambda c: bool(c.get('sca_off_session_fallback_url'))),
    Rule('SUBRM006', 'CRITICAL', 'Deduplicate Stripe/Shopify invoice.payment_failed webhook events', lambda c: bool(c.get('dunning_webhook_idempotency_ok'))),
    Rule('SUBRM007', 'CRITICAL', 'Preserve user access during >= 7-day soft-decline grace window', lambda c: float(c.get('grace_period_days_min', -1)) >= 7.0),
    Rule('SUBRM008', 'CRITICAL', 'Seal subscription recovery & dunning audit report with SHA-256', lambda c: bool(c.get('dunning_audit_sha256_sealed'))),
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
    p = argparse.ArgumentParser(description="LS-255 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-dunning", nargs=4, metavar=('PROFILE', 'ANNUAL_ARR_USD', 'FAILED_PMT_PCT', 'RECOVERY_RATE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_dunning")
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
