#!/usr/bin/env python3
"""SaasPriceIncreaseNRR Mini (Product119 Companion) — Open-Source MIT Companion to Product119 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("PRICM001", "CRITICAL", "Advance Notice >= 45 Days", "Give existing subscribers >= 45 days advance written notice", lambda c: float(c.get("advance_notice_days", 0)) >= 45.0),
    ("PRICM002", "CRITICAL", "Shipped Value Recap Included", "Open price-increase notice with 12-month product upgrades delivered", lambda c: bool(c.get("value_recap_shipped_included"))),
    ("PRICM003", "CRITICAL", "Annual Grandfathering Bridge", "Offer monthly users a 12/24-month legacy rate lock via annual prepay", lambda c: bool(c.get("annual_grandfathering_bridge_on"))),
    ("PRICM004", "CRITICAL", "Cohort-Segmented Rollout", "Segment legacy cohorts by tenure, usage, and NPS before rollout", lambda c: bool(c.get("legacy_cohort_segmented"))),
    ("PRICM005", "CRITICAL", "Single-Step Uplift Cap <= 20%", "Cap unbundled annual renewal price increases <= 20% per cycle", lambda c: 0 < float(c.get("max_surprise_uplift_pct", 999)) <= 20.0),
    ("PRICM006", "CRITICAL", "High-ACV CSM Pre-Briefing", "Have AE/CSM brief top-20% ACV accounts 30 days pre-notice", lambda c: bool(c.get("csm_high_acv_outreach_before_email"))),
    ("PRICM007", "CRITICAL", "Immutable Stripe Price Versioning", "Create new Stripe/Paddle Price IDs rather than mutating legacy prices", lambda c: bool(c.get("stripe_price_versioning_immutable"))),
    ("PRICM008", "CRITICAL", "Save-Desk Downgrade & Pause Path", "Provide self-serve downgrade/pause save path on cancel flows", lambda c: bool(c.get("save_desk_downgrade_option_ready"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_nrr_uplift(active_customers: float, avg_arpa_usd: float, uplift_pct: float, retention_pct: float) -> dict[str, Any]:
    cust = max(10.0, float(active_customers))
    arpa = max(10.0, float(avg_arpa_usd))
    uplift = max(1.0, float(uplift_pct)) / 100.0
    ret = min(100.0, max(50.0, float(retention_pct))) / 100.0
    baseline_mrr = round(cust * arpa, 2)
    post_mrr = round(cust * ret * arpa * (1.0 + uplift), 2)
    arr = round(post_mrr * 12.0, 2)
    nrr_pct = round((post_mrr / max(1.0, baseline_mrr)) * 100.0, 2)
    sha = hashlib.sha256(f"{cust:.1f}:{arpa:.2f}:{uplift:.3f}:{ret:.3f}:{arr:.2f}".encode("utf-8")).hexdigest()
    return {"post_uplift_mrr_usd": post_mrr, "annualized_nrr_arr_usd": arr, "projected_nrr_pct": nrr_pct, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SaasPriceIncreaseNRR Mini (Product119 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-nrr-uplift", nargs=4, metavar=("ACTIVE_CUSTOMERS", "AVG_ARPA_USD", "UPLIFT_PCT", "RETENTION_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_nrr_uplift:
        a, b, c, d = args.estimate_nrr_uplift
        print(json.dumps(estimate_nrr_uplift(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
