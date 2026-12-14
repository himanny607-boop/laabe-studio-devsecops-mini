#!/usr/bin/env python3
"""SaasReferralG2ViralArr Mini (Product115 Companion) — Open-Source MIT Companion to Product115 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("REFVM001", "CRITICAL", "NPS 9-10 Peak-Moment Trigger", "Trigger referral & G2 advocacy requests right after verified NPS 9-10 wins", lambda c: bool(c.get("nps_promoter_trigger_on"))),
    ("REFVM002", "CRITICAL", "Double-Sided Invoice Credit", "Offer symmetric double-sided credits for referrer and referred peer", lambda c: bool(c.get("double_sided_credit_active"))),
    ("REFVM003", "CRITICAL", "G2 & Capterra Verified Sprints", "Run structured quarterly G2/Capterra review sprints after customer milestones", lambda c: bool(c.get("g2_verified_review_sprint_on"))),
    ("REFVM004", "CRITICAL", "FTC & G2 Disclosure Compliance", "Include explicit FTC/G2 honest-review disclosures regardless of incentive", lambda c: bool(c.get("ftc_incentive_disclosure_clear"))),
    ("REFVM005", "CRITICAL", "Champion Job-Change Tracker", "Track power-user champion job changes in CRM and automate 14-day alumni plays", lambda c: bool(c.get("champion_job_change_tracked"))),
    ("REFVM006", "CRITICAL", "1-Click Forwardable Intro Blurb", "Provide pre-written 3-sentence peer-intro snippet inside referral modal", lambda c: bool(c.get("one_click_forward_email_ready"))),
    ("REFVM007", "CRITICAL", "Powered-By Shared Artifact Loop", "Embed Powered-By attribution on shared external reports and client portals", lambda c: bool(c.get("powered_by_artifact_viral_on"))),
    ("REFVM008", "CRITICAL", "CRM Referral Attribution Sync", "Track referrer_account_id and advocacy source inside HubSpot/Salesforce", lambda c: bool(c.get("crm_referral_attribution_synced"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_viral_arr(active_customers: float, referral_invite_pct: float, referral_close_pct: float, acv_usd: float) -> dict[str, Any]:
    customers = max(10.0, float(active_customers))
    invite_rate = min(80.0, max(1.0, float(referral_invite_pct))) / 100.0
    close_rate = min(65.0, max(1.0, float(referral_close_pct))) / 100.0
    acv = max(500.0, float(acv_usd))
    annual_referrals = round(customers * invite_rate * 1.45, 1)
    closed_referral_logos = round(annual_referrals * close_rate, 1)
    viral_k_factor = round((invite_rate * 1.45) * close_rate, 4)
    projected_new_arr_usd = round(closed_referral_logos * acv, 2)
    sha = hashlib.sha256(f"{customers:.1f}:{invite_rate:.3f}:{close_rate:.3f}:{projected_new_arr_usd:.2f}".encode("utf-8")).hexdigest()
    return {"annual_qualified_referrals": annual_referrals, "closed_referral_logos": closed_referral_logos, "viral_k_factor": viral_k_factor, "projected_new_arr_usd": projected_new_arr_usd, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SaasReferralG2ViralArr Mini (Product115 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-viral-arr", nargs=4, metavar=("ACTIVE_CUSTOMERS", "REFERRAL_INVITE_PCT", "REFERRAL_CLOSE_PCT", "ACV_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_viral_arr:
        a, b, c, d = args.estimate_viral_arr
        print(json.dumps(estimate_viral_arr(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
