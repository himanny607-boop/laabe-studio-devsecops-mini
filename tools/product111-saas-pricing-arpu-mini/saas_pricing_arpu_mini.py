#!/usr/bin/env python3
"""SaasPricingArpu Mini (Product111 Companion) — Open-Source MIT Companion to Product111 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("PRCM001", "CRITICAL", "Good/Better/Best >= 2.2x Spread", "Maintain >= 2.2x price spread between entry and mid/pro tiers to avoid mid-tier cannibalization", lambda c: float(c.get("tier_spread_ratio", 0)) >= 2.2),
    ("PRCM002", "CRITICAL", "Annual Toggle Defaulted ON", "Default pricing-table toggle to Annual billing with transparent monthly equivalent display", lambda c: bool(c.get("annual_toggle_default_on"))),
    ("PRCM003", "CRITICAL", "Annual Discount >= 17%", "Offer >= 17% (e.g. 20% / 2 months free) discount on annual upfront SaaS plans", lambda c: float(c.get("annual_discount_pct", 0)) >= 17.0),
    ("PRCM004", "CRITICAL", "Aligned Value Metric Scaling", "Scale tier prices along a clear usage/value axis (seats, workspaces, API runs, tracked assets)", lambda c: bool(c.get("value_metric_aligned"))),
    ("PRCM005", "CRITICAL", "80% Quota Upgrade Trigger", "Display proactive in-app upgrade ROI modal when accounts hit 80% of tier quota", lambda c: bool(c.get("quota_80pct_upgrade_prompt"))),
    ("PRCM006", "CRITICAL", "Enterprise SSO/SCIM Tier Gate", "Gate SAML SSO, SCIM provisioning, and SOC2 audit packs exclusively to Enterprise/Scale tier", lambda c: bool(c.get("sso_scim_enterprise_gated"))),
    ("PRCM007", "CRITICAL", "Grandfathering Notice >= 30d", "Provide >= 30 days advance notice + optional 12-month legacy rate-lock before price hikes", lambda c: float(c.get("grandfather_notice_days", 0)) >= 30.0),
    ("PRCM008", "CRITICAL", "Promo Margin Floor >= 70%", "Cap promotional discounts so effective SaaS gross margin never drops below 70%", lambda c: float(c.get("coupon_margin_floor_pct", 0)) >= 70.0),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_arpu(active_paying_accounts: float, current_arpu_usd: float, tier_upgrade_lift_pct: float, annual_mix_pct: float) -> dict[str, Any]:
    accts = max(10.0, float(active_paying_accounts))
    arpu = max(5.0, float(current_arpu_usd))
    lift = min(150.0, max(1.0, float(tier_upgrade_lift_pct))) / 100.0
    ann_mix = min(100.0, max(0.0, float(annual_mix_pct))) / 100.0
    new_arpu = round(arpu * (1.0 + lift * (0.75 + 0.25 * ann_mix)), 2)
    monthly_mrr_delta = round(accts * (new_arpu - arpu), 2)
    annual_arr_lift = round(monthly_mrr_delta * 12.0, 2)
    sha = hashlib.sha256(f"{accts:.2f}:{arpu:.2f}:{new_arpu:.2f}:{annual_arr_lift:.2f}".encode("utf-8")).hexdigest()
    return {"projected_new_arpu_usd": new_arpu, "monthly_mrr_lift_usd": monthly_mrr_delta, "annual_arr_lift_usd": annual_arr_lift, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SaasPricingArpu Mini (Product111 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-arpu", nargs=4, metavar=("ACTIVE_ACCOUNTS", "CURRENT_ARPU_USD", "UPGRADE_LIFT_PCT", "ANNUAL_MIX_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_arpu:
        a, b, c, d = args.estimate_arpu
        print(json.dumps(estimate_arpu(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
