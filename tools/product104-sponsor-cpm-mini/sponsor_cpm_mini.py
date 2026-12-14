#!/usr/bin/env python3
"""SponsorCpm Mini — Open-Source MIT Companion to Product104 ($12).

Zero-dependency Python 3.11+ offline CLI:
  - 8 core sponsorship & CPM rules (SPONM001-SPONM008)
  - Multi-slot bundle CPM & revenue estimator + SHA-256 seal
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ('SPONM001', 'CRITICAL', 'CPM Floor Guard', 'Enforce minimum effective CPM floor >= $35 USD on B2B SaaS & DevTools slots', lambda c: float(c.get('effective_cpm_floor_usd_min', 0)) >= 35.0),
    ('SPONM002', 'CRITICAL', 'Dedicated vs Integrated', 'Price 60-90s dedicated integrations separately from 30s pre-roll mentions', lambda c: bool(c.get('format_tier_pricing_separated'))),
    ('SPONM003', 'CRITICAL', '3-Pack Bundle Anchor', 'Anchor enterprise sponsors on 3-episode multi-touch bundles instead of single slots', lambda c: bool(c.get('three_episode_bundle_offered'))),
    ('SPONM004', 'CRITICAL', 'UTM + Vanity Tracking', 'Attach tracked UTM + vanity shortlinks and unique NEWYEAR2027 promo code', lambda c: bool(c.get('utm_vanity_link_enforced'))),
    ('SPONM005', 'CRITICAL', '50% Upfront Deposit', 'Require >= 50% upfront deposit before reserving calendar inventory', lambda c: float(c.get('upfront_deposit_pct_min', 0)) >= 50.0),
    ('SPONM006', 'CRITICAL', '90s Hook Retention', 'Place primary sponsorship integration inside high-retention window (<= 25% mark)', lambda c: bool(c.get('sponsor_read_first_90s_hook'))),
    ('SPONM007', 'CRITICAL', 'FTC Disclosure', 'Include compliant FTC/ASA paid sponsorship disclosure in description & audio', lambda c: bool(c.get('ftc_paid_partnership_disclosed'))),
    ('SPONM008', 'CRITICAL', 'Make-Good Threshold', 'Guarantee >= 85% 30-day impression delivery floor with clear make-good SLA', lambda c: float(c.get('impression_make_good_floor_pct', 0)) >= 85.0)
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_cpm_revenue(views_or_subs: float, target_cpm_usd: float, sponsor_slots: float, conv_lift_pct: float) -> dict[str, Any]:
    reach = max(1000.0, float(views_or_subs))
    cpm = max(10.0, float(target_cpm_usd))
    slots = max(1.0, float(sponsor_slots))
    lift = min(100.0, max(0.0, float(conv_lift_pct))) / 100.0
    per_slot = round((reach / 1000.0) * cpm, 2)
    bundle_gross = round(per_slot * slots * (1.0 + lift * 0.35), 2)
    annualized = round(bundle_gross * 4.0, 2)
    sha = hashlib.sha256(f"{reach:.2f}:{cpm:.2f}:{slots:.2f}:{lift:.4f}:{annualized:.2f}".encode("utf-8")).hexdigest()
    return {"per_slot_rate_usd": per_slot, "bundle_package_usd": bundle_gross, "annualized_sponsor_revenue_usd": annualized, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SponsorCpm Mini (Product104 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-cpm", nargs=4, metavar=("VIEWS_OR_SUBS", "TARGET_CPM_USD", "SPONSOR_SLOTS", "CONV_LIFT_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_cpm:
        a, b, c, d = args.estimate_cpm
        print(json.dumps(estimate_cpm_revenue(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
