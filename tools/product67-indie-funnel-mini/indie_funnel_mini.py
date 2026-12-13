#!/usr/bin/env python3
"""IndieFunnel Mini (MIT) — Indie Hacker First-Sale Pricing Ladder Calculator & 8-Rule Launch Checker."""

from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Any, Dict, List

RULES = {
    "IHFM001": ("HIGH", "Initial paid hook should be <= $15 to minimize impulse friction."),
    "IHFM002": ("HIGH", "Floor paid SKU at >= $7 so fixed PSP fees do not destroy net margin."),
    "IHFM003": ("HIGH", "Pricing ladder should include at least 3 distinct tiers (Hook -> Tripwire -> Pro)."),
    "IHFM004": ("MEDIUM", "Tripwire price should be 2x-4x Hook price for clean value anchoring."),
    "IHFM005": ("MEDIUM", "Pro tier should be >= 3x Tripwire price to lift blended LTV."),
    "IHFM006": ("HIGH", "Live checkout URL must be verified before launch."),
    "IHFM007": ("HIGH", "Receipt upsell or in-product upgrade path must be configured."),
    "IHFM008": ("MEDIUM", "Monthly targeted traffic must exceed minimum visitors required for first sale."),
}

PSP_FEES = {
    "stripe": (0.029, 0.30),
    "lemonsqueezy": (0.050, 0.50),
    "whop": (0.030, 0.30),
    "gumroad": (0.100, 0.50),
}


def simulate_mini_funnel(
    visitors: int = 3000,
    hook_cvr: float = 0.03,
    tripwire_attach: float = 0.25,
    pro_attach: float = 0.12,
    hook_price: float = 9.0,
    tripwire_price: float = 24.0,
    pro_price: float = 99.0,
    psp: str = "stripe",
) -> Dict[str, Any]:
    if psp not in PSP_FEES:
        raise ValueError(f"Unsupported PSP: {psp}")
    pct, fixed = PSP_FEES[psp]
    n_hook = visitors * hook_cvr
    n_trip = n_hook * tripwire_attach
    n_pro = n_trip * pro_attach
    gross = n_hook * hook_price + n_trip * tripwire_price + n_pro * pro_price
    fees = (
        n_hook * (hook_price * pct + fixed)
        + n_trip * (tripwire_price * pct + fixed)
        + n_pro * (pro_price * pct + fixed)
    )
    net = max(0.0, gross - fees)
    return {
        "psp": psp,
        "monthly_gross_usd": round(gross, 2),
        "monthly_net_usd": round(net, 2),
        "net_margin_pct": round((100.0 * net / gross), 2) if gross > 0 else 0.0,
        "visitors_for_first_sale": math.ceil(1.0 / hook_cvr) if hook_cvr > 0 else 0,
    }


def audit_launch_plan(plan: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []

    def add(rid: str, msg: str) -> None:
        findings.append({"rule_id": rid, "severity": RULES[rid][0], "message": msg})

    hook = float(plan.get("hook_price", 0))
    trip = float(plan.get("tripwire_price", 0))
    pro = float(plan.get("pro_price", 0))
    tiers = int(plan.get("tier_count", 0))
    visitors = int(plan.get("monthly_visitors", 0))
    cvr = float(plan.get("hook_cvr", 0))

    if hook > 15.0:
        add("IHFM001", f"Hook price ${hook} exceeds $15 micro-impulse threshold.")
    if 0 < hook < 7.0:
        add("IHFM002", f"Hook price ${hook} below $7 fee-efficiency floor.")
    if tiers < 3:
        add("IHFM003", f"Only {tiers} pricing tier(s); recommend >= 3 rungs.")
    if hook > 0 and trip > 0 and not (2.0 * hook <= trip <= 4.0 * hook):
        add("IHFM004", f"Tripwire ${trip} outside 2x-4x Hook ${hook} anchor range.")
    if trip > 0 and pro > 0 and pro < 3.0 * trip:
        add("IHFM005", f"Pro ${pro} below 3x Tripwire ${trip}.")
    if not plan.get("checkout_verified", False):
        add("IHFM006", "Checkout URL not verified live.")
    if not plan.get("receipt_upsell", False):
        add("IHFM007", "Receipt upsell path missing.")
    min_v = math.ceil(1.0 / cvr) if cvr > 0 else 10**9
    if visitors < min_v:
        add("IHFM008", f"Monthly visitors {visitors} below first-sale threshold {min_v}.")

    return {
        "tool": "IndieFunnel Mini (MIT)",
        "status": "PASS" if not findings else "FAIL",
        "finding_count": len(findings),
        "findings": findings,
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="IndieFunnel Mini — MIT companion for Product67 ($9)")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--visitors", type=int, default=3000)
    ap.add_argument("--psp", default="stripe", choices=sorted(PSP_FEES))
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": k, "severity": v[0], "description": v[1]} for k, v in RULES.items()], indent=2))
        return 0
    print(json.dumps(simulate_mini_funnel(visitors=args.visitors, psp=args.psp), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
