#!/usr/bin/env python3
"""ProrationAsc606 Mini (LS-267 Companion) — Open-Source MIT Companion to LS-267 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "STRIPE_MIDCYCLE_SEAT_UPGRADE": [
        "Stripe-SecondLevel-Proration",
        0.54,
        152000,
        54.0
    ],
    "SHOPIFY_APP_ANNUAL_PRORATION": [
        "Shopify-Billing-GraphQL-Sync",
        0.51,
        134000,
        51.0
    ],
    "ASC606_RATABLE_DAILY_CLOSE": [
        "Daily-Unearned-Rev-Ledger",
        0.56,
        168000,
        56.0
    ],
    "MULTI_CURRENCY_EUR_USD_FX": [
        "Invoice-Close-FX-Rate-Lock",
        0.52,
        142000,
        52.0
    ],
    "PROSPECTIVE_CONTRACT_MOD": [
        "ASC606-10-25-Prospective-Mod",
        0.53,
        146000,
        53.0
    ],
    "CFO_AUDIT_ZERO_VARIANCE": [
        "Big4-ASC606-Audit-Ready",
        0.58,
        188000,
        58.0
    ]
}
RULES = [
    ('PRORM001', 'CRITICAL', 'Exact-Second Proration', 'Compute mid-cycle upgrades/downgrades at second-level precision instead of day rounding', lambda c: bool(c.get('proration_second_level_precision'))),
    ('PRORM002', 'CRITICAL', 'Invoice Preview Gate', 'Require upcoming invoice preview simulation before committing seat/tier upgrades', lambda c: bool(c.get('invoice_preview_before_commit'))),
    ('PRORM003', 'CRITICAL', 'ASC 606 Oblig Split', 'Separate one-time onboarding fees from ratable subscription performance obligations', lambda c: bool(c.get('asc606_performance_oblig_split'))),
    ('PRORM004', 'CRITICAL', 'Daily Deferred Sync', 'Reconcile deferred revenue sub-ledger daily against active billing period timestamps', lambda c: bool(c.get('daily_deferred_rev_reconciled'))),
    ('PRORM005', 'CRITICAL', 'Idempotent Update', 'Attach deterministic idempotency keys on every subscription upgrade/downgrade API call', lambda c: bool(c.get('subscription_update_idempotent'))),
    ('PRORM006', 'CRITICAL', 'Downgrade Credit Cap', 'Route mid-cycle downgrade credits to customer credit balance with audit trail', lambda c: bool(c.get('downgrade_credit_note_governed'))),
    ('PRORM007', 'CRITICAL', 'Multi-Currency FX', 'Lock ASC 606 revenue recognition FX rate at invoice finalization timestamp', lambda c: bool(c.get('asc606_fx_rate_locked_at_close'))),
    ('PRORM008', 'CRITICAL', 'Contract Mod Tagging', 'Classify upgrades as prospective vs cumulative catch-up under ASC 606-10-25', lambda c: bool(c.get('asc606_mod_prospective_tagged'))),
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
    p = argparse.ArgumentParser(description='ProrationAsc606 Mini (LS-267 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-proration', nargs=4, metavar=('PROFILE', 'ACTIVE_SUBS', 'MIDCYCLE_UPGRADES_MO', 'DEFERRED_REV_VARIANCE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_proration')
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
