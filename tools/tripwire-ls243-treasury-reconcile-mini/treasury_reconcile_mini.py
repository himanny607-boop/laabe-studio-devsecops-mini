#!/usr/bin/env python3
"""LS-243 Centennial MIT Mini — Stripe, PayPal & Multi-Entity Bank Treasury Reconciliation Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[str, int]] = {
    "STRIPE_US_PAYOUT_T2": [
        "Stripe",
        2
    ],
    "PAYPAL_MERCHANT_SETTLEMENT": [
        "PayPal",
        1
    ],
    "MULTI_ENTITY_SUBSIDIARY_INTERCO": [
        "MultiEntity-GL",
        3
    ],
    "MERCURY_BREX_ACH_SWEEP": [
        "Mercury/Brex",
        1
    ],
    "WISE_MULTI_CURRENCY_FX_TREASURY": [
        "Wise-FX",
        1
    ],
    "SEPA_INSTANT_EU_ENTITY": [
        "SEPA-Instant",
        1
    ],
    "ADYEN_MARKETPLACE_SPLIT": [
        "Adyen",
        2
    ],
    "LEMONSQUEEZY_GUMROAD_MOR_PAYOUT": [
        "MoR-Payout",
        14
    ],
    "JPMORGAN_TREASURY_CAMT053": [
        "JPM-ISO20022",
        1
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('TREASM001', 'CRITICAL', 'Stripe BalanceTransaction IDs matched to bank payouts', lambda c: bool(c.get('stripe_balance_tx_matched'))),
    Rule('TREASM002', 'CRITICAL', 'PayPal settlement fee & rolling reserve reconciled', lambda c: bool(c.get('paypal_reserve_fee_reconciled'))),
    Rule('TREASM003', 'CRITICAL', 'CAMT.053 / MT940 signed bank statement ingestion active', lambda c: bool(c.get('camt053_or_mt940_ingested'))),
    Rule('TREASM004', 'CRITICAL', 'Duplicate payout / double-refund idempotency guard active', lambda c: bool(c.get('duplicate_payout_guard_active'))),
    Rule('TREASM005', 'HIGH', 'Unapplied cash suspense aging <= 48 hours', lambda c: float(c.get('unapplied_cash_aging_hours_max', 999999)) <= 48),
    Rule('TREASM006', 'HIGH', 'Processor interchange & FX variance <= 5 bps', lambda c: float(c.get('fee_variance_bps_max', 999999)) <= 5.0),
    Rule('TREASM007', 'HIGH', 'Maker-checker dual approval enforced on write-offs', lambda c: bool(c.get('manual_writeoff_dual_approved'))),
    Rule('TREASM008', 'HIGH', 'SHA-256 tamper seal sealed on treasury close packet', lambda c: bool(c.get('reconciliation_sha256_sealed'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_reconciliation(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    stack, f1 = PROFILES.get(profile.upper(), PROFILES["STRIPE_US_PAYOUT_T2"])
    a = max(10.0, float(v1))
    b = max(0.5, float(v2))
    c = max(0.5, float(v3))
    monthly = round((a * 0.008) + (b * 12.0) + (c * 8.0) + (f1 * 100.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{profile.upper()}:{a:.1f}:{annual:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "stack": stack,
        "monthly_protected_usd": monthly,
        "annual_protected_usd": annual,
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-243 Centennial MIT Mini — Stripe, PayPal & Multi-Entity Bank Treasury Reconciliation Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-reconciliation", nargs=4, metavar=("PROFILE", "MONTHLY_VOL_USD", "UNREC_BPS", "FEE_LEAK_BPS"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    val = getattr(args, "analyze_reconciliation")
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_reconciliation(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
