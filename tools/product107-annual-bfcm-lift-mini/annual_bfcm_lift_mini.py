#!/usr/bin/env python3
"""AnnualBfcmLift Mini (Product107 Companion) — Open-Source MIT Companion to Product107 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ('ABFCM001', 'CRITICAL', 'Annual Discount Anchor', 'Offer >= 20% effective annual discount (2-3 months free) on monthly-to-annual upgrades', lambda c: float(c.get('annual_migration_discount_pct', 0)) >= 20.0),
    ('ABFCM002', 'CRITICAL', '1-Click Prorated Switch', 'Provide 1-click prorated monthly-to-annual switch inside billing portal without cancel', lambda c: bool(c.get('one_click_prorated_upgrade'))),
    ('ABFCM003', 'CRITICAL', 'BFCM VIP Early Access', 'Open Black-Friday VIP early access 48 hours prior for active monthly & waitlist users', lambda c: bool(c.get('bfcm_vip_early_access_48h'))),
    ('ABFCM004', 'CRITICAL', 'Zero Perpetual 70%-Off Trap', 'Limit deep BFCM promo discounts to first-year billing or annual bundles (never lifetime 70% off)', lambda c: bool(c.get('first_year_promo_bounded'))),
    ('ABFCM005', 'CRITICAL', 'Cyber-Week Countdown Lock', 'Enforce hard UTC deadline on Cyber-Monday final-call emails with authentic coupon expiry', lambda c: bool(c.get('cyber_week_hard_expiry_locked'))),
    ('ABFCM006', 'CRITICAL', 'Bonus Value Stack Option', 'Pair annual switches with high-margin digital bonuses (templates, onboarding, seats) over raw price cuts', lambda c: bool(c.get('bonus_value_stack_included'))),
    ('ABFCM007', 'CRITICAL', 'Cancel-Save Annual Pivot', 'Present discounted annual downgrade/pause option inside voluntary cancel flow', lambda c: bool(c.get('cancel_save_annual_offer'))),
    ('ABFCM008', 'CRITICAL', 'Renewal Reminder Transparency', 'Send mandatory 7-day pre-renewal reminder before annual auto-renewals to stop chargebacks', lambda c: bool(c.get('annual_renewal_notice_7d'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_annual_lift(monthly_active_subs: float, arpa_usd: float, annual_migration_pct: float, bfcm_promo_conv_pct: float) -> dict[str, Any]:
    subs = max(25.0, float(monthly_active_subs))
    arpa = max(10.0, float(arpa_usd))
    mig = min(80.0, max(1.0, float(annual_migration_pct))) / 100.0
    bfcm = min(60.0, max(1.0, float(bfcm_promo_conv_pct))) / 100.0
    annual_cash_unlock = round((subs * mig + subs * bfcm) * arpa * 9.6, 2)
    sha = hashlib.sha256(f"{subs:.2f}:{arpa:.2f}:{mig:.4f}:{bfcm:.4f}:{annual_cash_unlock:.2f}".encode("utf-8")).hexdigest()
    return {"annual_cash_unlock_usd": annual_cash_unlock, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="AnnualBfcmLift Mini (Product107 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-lift", nargs=4, metavar=("MONTHLY_ACTIVE_SUBS", "ARPA_USD", "ANNUAL_MIGRATION_PCT", "BFCM_PROMO_CONVERSION_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_lift:
        a, b, c, d = args.estimate_lift
        print(json.dumps(estimate_annual_lift(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
