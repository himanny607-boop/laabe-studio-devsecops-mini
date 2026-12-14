#!/usr/bin/env python3
"""LS-258 MIT Mini — 2027 Stripe, Shopify & SaaS Usage-Based / AI Token Metering & Overage Billing Auditor Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "STRIPE_BILLING_METERS": [
        "Stripe-Meter-Event-Stream",
        0.46,
        98000,
        46.0
    ],
    "AI_TOKEN_CREDIT_WALLET": [
        "LLM-Token-Prepaid-Ledger",
        0.52,
        134000,
        52.0
    ],
    "SHOPIFY_APP_USAGE_CHARGES": [
        "Shopify-AppUsageRecord-API",
        0.44,
        92000,
        44.0
    ],
    "OPENAI_ANTHROPIC_PROXY": [
        "Multi-LLM-InputOutput-Meter",
        0.54,
        148000,
        54.0
    ],
    "VECTOR_DB_STORAGE_OPS": [
        "Vector-ReadWrite-Unit-Bill",
        0.47,
        108000,
        47.0
    ],
    "BILLING_RECONCILE_WAR_ROOM": [
        "Zero-Leak-Revenue-Audit",
        0.56,
        168000,
        56.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('UBILM001', 'CRITICAL', 'Enforce deterministic idempotency_key on every usage meter event', lambda c: bool(c.get('idempotency_key_enforced'))),
    Rule('UBILM002', 'CRITICAL', 'Meter input, cached-input & output LLM tokens separately with exact rates', lambda c: bool(c.get('separate_io_token_metering'))),
    Rule('UBILM003', 'CRITICAL', 'Flush billing meter batch aggregation within <= 60 seconds', lambda c: 0 < float(c.get('meter_aggregation_lag_sec_max', 9999)) <= 60.0),
    Rule('UBILM004', 'CRITICAL', 'Use atomic DB transactions / row locks for credit wallet debits', lambda c: bool(c.get('atomic_wallet_debit_lock'))),
    Rule('UBILM005', 'CRITICAL', 'Trigger automated alerts at 80%, 95% & 100% of included quota', lambda c: bool(c.get('multi_threshold_usage_alerts'))),
    Rule('UBILM006', 'CRITICAL', 'Enforce tenant overage hard-cap circuit breaker to prevent runaway bills', lambda c: bool(c.get('overage_hard_cap_enabled'))),
    Rule('UBILM007', 'CRITICAL', 'Reject or normalize meter timestamps outside <= 300s clock skew', lambda c: 0 < float(c.get('event_clock_skew_sec_max', 9999)) <= 300.0),
    Rule('UBILM008', 'CRITICAL', 'Alert when tenant LLM/COGS cost exceeds >= 65% of metered revenue', lambda c: 0 < float(c.get('max_cogs_to_revenue_pct', 100)) <= 65.0)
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
    p = argparse.ArgumentParser(description="LS-258 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-billing", nargs=4, metavar=('PROFILE', 'MONTHLY_EVENTS', 'AVG_UNIT_PRICE_USD', 'UNBILLED_LEAK_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_billing")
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
