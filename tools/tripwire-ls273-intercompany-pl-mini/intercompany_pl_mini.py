#!/usr/bin/env python3
"""IntercompanyPL Mini (LS-273 Companion) — Open-Source MIT Companion to LS-273 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "US_HOLDCO_EU_SUB_CONSOL": [
        "US-DE-Corp-Plus-EU-GmbH",
        0.58,
        198000,
        58.0
    ],
    "STRIPE_CONNECT_MULTI_ENTITY": [
        "Stripe-Multi-Account-Split",
        0.57,
        188000,
        57.0
    ],
    "SHOPIFY_PLUS_MULTI_STORE_CONSOL": [
        "Shopify-US-UK-CA-Rollup",
        0.56,
        182000,
        56.0
    ],
    "ASC830_IAS21_FX_TRANSLATION": [
        "Closing-Avg-CTA-Reserve",
        0.57,
        190000,
        57.0
    ],
    "SAAS_IP_ROYALTY_ELIMINATION": [
        "CostPlus-Transfer-Pricing",
        0.59,
        204000,
        59.0
    ],
    "INTERCO_LOAN_INTEREST_NETTING": [
        "Zero-Net-Interest-Mirror",
        0.54,
        168000,
        54.0
    ]
}
RULES = [
    ('ICELM001', 'CRITICAL', 'Due-To / Due-From Balance', 'Enforce zero net imbalance between Due-To and Due-From intercompany accounts', lambda c: bool(c.get('due_to_from_balanced'))),
    ('ICELM002', 'CRITICAL', 'Interco Revenue Elimination', 'Eliminate 100% of internal SaaS licensing, royalty, and service revenue', lambda c: bool(c.get('interco_revenue_eliminated'))),
    ('ICELM003', 'CRITICAL', 'FX Closing vs Avg Rate', 'Translate Balance Sheet at closing spot rate and P&L at period average rate (ASC 830)', lambda c: bool(c.get('asc830_fx_rates_applied'))),
    ('ICELM004', 'CRITICAL', 'Stripe Multi-Entity Routing', 'Map each Stripe Connect / legal entity payout to isolated entity clearing GL', lambda c: bool(c.get('stripe_entity_gl_isolated'))),
    ('ICELM005', 'CRITICAL', 'Shopify Multi-Store Recon', 'Reconcile cross-store Shopify Markets payouts, refunds, and chargebacks per entity', lambda c: bool(c.get('shopify_multistore_reconciled'))),
    ('ICELM006', 'CRITICAL', 'Unrealized Profit Elim', 'Eliminate unrealized intercompany profit in ending inventory and capitalized IP', lambda c: bool(c.get('unrealized_profit_eliminated'))),
    ('ICELM007', 'CRITICAL', "Transfer Pricing Arm's-Length", 'Validate cost-plus / TNMM markup within OECD & IRS Sec 482 benchmark band', lambda c: bool(c.get('transfer_pricing_policy_locked'))),
    ('ICELM008', 'CRITICAL', 'Period Close SHA-256 Lock', 'Seal closed consolidation periods with immutable SHA-256 audit hash', lambda c: bool(c.get('period_close_sha256_locked'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='IntercompanyPL Mini (LS-273 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-consolidation', nargs=4, metavar=('PROFILE', 'MONTHLY_INTERCO_VOLUME_USD', 'ENTITY_COUNT', 'UNRECONCILED_TX_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_consolidation')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
