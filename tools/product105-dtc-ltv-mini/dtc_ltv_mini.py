#!/usr/bin/env python3
"""DtcLtv Mini — Open-Source MIT Companion to Product105 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("DTCFM001", "CRITICAL", "TCPA Express Consent", "Require double opt-in TCPA express written consent & STOP compliance", lambda c: bool(c.get("tcpa_express_consent_verified"))),
    ("DTCFM002", "CRITICAL", "Quiet Hours Guard", "Enforce 8:00 AM–9:00 PM recipient local timezone quiet hours", lambda c: bool(c.get("sms_quiet_hours_enforced"))),
    ("DTCFM003", "CRITICAL", "One-Click Upsell", "Deploy 1-click post-purchase upsell between checkout & thank-you page", lambda c: bool(c.get("one_click_post_purchase_upsell"))),
    ("DTCFM004", "CRITICAL", "90-Day Repeat Rate", "Maintain >= 28% 90-day repeat purchase rate across active cohorts", lambda c: float(c.get("repeat_purchase_90d_pct_min", 0)) >= 28.0),
    ("DTCFM005", "CRITICAL", "VIP Tier Threshold", "Segment top 10% LTV customers into dedicated VIP early-access tier", lambda c: bool(c.get("vip_tier_segmentation_active"))),
    ("DTCFM006", "CRITICAL", "Monthly SMS Cap", "Cap promotional SMS blasts at <= 4 messages per subscriber per 30 days", lambda c: 0 < int(c.get("sms_monthly_freq_cap_max", 999999)) <= 4),
    ("DTCFM007", "CRITICAL", "Margin-Safe Promo", "Enforce >= 55% gross margin floor after loyalty/upsell promo discounts", lambda c: float(c.get("post_promo_gross_margin_pct", 0)) >= 55.0),
    ("DTCFM008", "CRITICAL", "Replenishment Trigger", "Send predictive replenishment SMS 5 days prior to product depletion", lambda c: bool(c.get("predictive_replenishment_armed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_ltv_lift(monthly_orders: float, aov_usd: float, repeat_rate_pct: float, sms_optin_pct: float) -> dict[str, Any]:
    orders = max(50.0, float(monthly_orders))
    aov = max(15.0, float(aov_usd))
    rep = min(90.0, max(5.0, float(repeat_rate_pct))) / 100.0
    opt = min(95.0, max(5.0, float(sms_optin_pct))) / 100.0
    upsell_monthly = round(orders * aov * 0.14 * (0.6 + opt), 2)
    vip_repeat_monthly = round(orders * rep * aov * 0.42, 2)
    annual = round((upsell_monthly + vip_repeat_monthly) * 12.0, 2)
    sha = hashlib.sha256(f"{orders:.2f}:{aov:.2f}:{rep:.4f}:{opt:.4f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"monthly_upsell_revenue_usd": upsell_monthly, "monthly_vip_retention_usd": vip_repeat_monthly, "annual_ltv_lift_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="DtcLtv Mini (Product105 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-ltv", nargs=4, metavar=("MONTHLY_ORDERS", "AOV_USD", "REPEAT_RATE_PCT", "SMS_OPTIN_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_ltv:
        a, b, c, d = args.estimate_ltv
        print(json.dumps(estimate_ltv_lift(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
