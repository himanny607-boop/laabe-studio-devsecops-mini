#!/usr/bin/env python3
"""LS-252 MIT Mini — Stripe, Shopify & Amazon VAT/GST/Sales Tax & Nexus Audit Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "US_SAAS_MULTI_STATE_NEXUS": [
        "Stripe-Tax-SaaS",
        0.42,
        95000,
        42.0
    ],
    "SHOPIFY_DTC_OMNICHANNEL": [
        "Shopify-Plus-DTC",
        0.48,
        120000,
        48.0
    ],
    "AMAZON_FBA_MARKETPLACE_US": [
        "Amazon-FBA-Split",
        0.45,
        110000,
        45.0
    ],
    "EU_OSS_DIGITAL_SAAS": [
        "EU-27-OSS-VAT",
        0.5,
        88000,
        50.0
    ],
    "UK_VAT_STRIPE_BILLING": [
        "UK-HMRC-MTD",
        0.4,
        76000,
        40.0
    ],
    "GLOBAL_MOR_COMPLIANCE": [
        "Global-MoR-Audit",
        0.43,
        86000,
        43.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('TAXNM001', 'CRITICAL', 'Track rolling 12-month $100k/200-txn Wayfair US economic nexus', lambda c: bool(c.get('us_wayfair_nexus_monitored'))),
    Rule('TAXNM002', 'CRITICAL', 'Monitor EUR 10,000 EU cross-border B2C OSS VAT threshold', lambda c: bool(c.get('eu_oss_vat_threshold_tracked'))),
    Rule('TAXNM003', 'CRITICAL', 'Separate Amazon Marketplace Facilitator withheld tax from seller remit', lambda c: bool(c.get('amazon_facilitator_tax_split'))),
    Rule('TAXNM004', 'CRITICAL', 'Reconcile Stripe Tax & Shopify order tax lines to GL within T+1d', lambda c: bool(c.get('stripe_shopify_ledger_parity'))),
    Rule('TAXNM005', 'CRITICAL', 'Validate EU VIES / UK / AU ABN VAT IDs before B2B reverse charge', lambda c: bool(c.get('vies_abn_vat_id_validated'))),
    Rule('TAXNM006', 'CRITICAL', 'Issue sequential tax credit notes on Stripe & Shopify refunds', lambda c: bool(c.get('refund_credit_note_tax_reversed'))),
    Rule('TAXNM007', 'CRITICAL', 'Keep tax rounding discrepancy vs PSP settlement <= 1 cent', lambda c: 0 <= float(c.get('tax_rounding_variance_cents_max', 999999)) <= 1.0),
    Rule('TAXNM008', 'CRITICAL', 'Seal reconciled tax nexus ledger and discrepancy report with SHA-256', lambda c: bool(c.get('reconciliation_sha256_sealed'))),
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
    p = argparse.ArgumentParser(description="LS-252 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-tax", nargs=4, metavar=('PROFILE', 'ANNUAL_GMV_USD', 'NEXUS_STATES', 'UNRECONCILED_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_tax")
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
