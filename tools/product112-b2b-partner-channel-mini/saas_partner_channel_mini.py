#!/usr/bin/env python3
"""SaasPartnerChannel Mini (Product112 Companion) — Open-Source MIT Companion to Product112 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ('PTNRM001', 'CRITICAL', 'Recurring Rev-Share Tiered 20-35%', 'Structure recurring partner rev-share between 20% and 35% with clear Platinum tier step-ups', lambda c: 20.0 <= float(c.get('recurring_revshare_pct', 0)) <= 35.0),
    ('PTNRM002', 'CRITICAL', '90-Day Attribution + Deal-Reg Lock', 'Enforce >= 90-day first/last-touch partner cookie and CRM-locked 90-day deal registration', lambda c: float(c.get('attribution_window_days', 0)) >= 90.0),
    ('PTNRM003', 'CRITICAL', 'Zero Self-Referral / Brand Bidding', 'Block self-referrals, employee coupons, and exact-match branded PPC keyword hijacking', lambda c: bool(c.get('anti_self_referral_ppc_guard'))),
    ('PTNRM004', 'CRITICAL', 'Refund Holdback Window >= 30d', 'Hold affiliate/partner commissions until after the 30-day Stripe/chargeback refund window', lambda c: float(c.get('payout_holdback_days', 0)) >= 30.0),
    ('PTNRM005', 'CRITICAL', 'W-9 / W-8BEN Tax Gate Enforced', 'Require verified W-9 (US) or W-8BEN (non-US) tax form prior to first partner payout', lambda c: bool(c.get('tax_form_gate_enforced'))),
    ('PTNRM006', 'CRITICAL', 'Agency Wholesale Seat Margin >= 25%', 'Grant certified agency resellers >= 25% wholesale margin on multi-client client workspaces', lambda c: float(c.get('agency_wholesale_margin_pct', 0)) >= 25.0),
    ('PTNRM007', 'CRITICAL', 'Clawback Policy on 60d Churn', 'Include automatic pro-rata commission clawback if referred annual deals churn within 60 days', lambda c: bool(c.get('churn_clawback_clause_on'))),
    ('PTNRM008', 'CRITICAL', 'Co-Sell CRM Opportunity Sync', 'Sync partner deal registrations bidirectionally with HubSpot/Salesforce to prevent AE conflict', lambda c: bool(c.get('crm_deal_reg_synced'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_channel_arr(active_partners: float, avg_deals_per_partner_yr: float, avg_acv_usd: float, commission_pct: float) -> dict[str, Any]:
    partners = max(1.0, float(active_partners))
    deals = max(0.5, float(avg_deals_per_partner_yr))
    acv = max(200.0, float(avg_acv_usd))
    comm = min(50.0, max(5.0, float(commission_pct))) / 100.0
    gross_arr = round(partners * deals * acv, 2)
    partner_payout = round(gross_arr * comm, 2)
    net_channel_arr = round(gross_arr - partner_payout, 2)
    sha = hashlib.sha256(f"{partners:.2f}:{deals:.2f}:{acv:.2f}:{net_channel_arr:.2f}".encode("utf-8")).hexdigest()
    return {"gross_partner_arr_usd": gross_arr, "partner_commission_usd": partner_payout, "net_retained_channel_arr_usd": net_channel_arr, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SaasPartnerChannel Mini (Product112 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-channel-arr", nargs=4, metavar=("ACTIVE_PARTNERS", "AVG_DEALS_YR", "AVG_ACV_USD", "COMMISSION_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_channel_arr:
        a, b, c, d = args.estimate_channel_arr
        print(json.dumps(estimate_channel_arr(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
