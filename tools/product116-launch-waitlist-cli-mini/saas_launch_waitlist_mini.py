#!/usr/bin/env python3
"""SaasLaunchWaitlist Mini (Product116 Companion) — Open-Source MIT Companion to Product116 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("LNCHM001", "CRITICAL", "Warmed Double-Opt-In Waitlist", "Warm pre-launch waitlist subscribers >= 14 days prior with double opt-in", lambda c: bool(c.get("waitlist_double_optin_warmed"))),
    ("LNCHM002", "CRITICAL", "First-Hour PH Launch Velocity", "Coordinate 00:01 PST Product Hunt launch wave across 3 timezone cohorts", lambda c: bool(c.get("first_hour_ph_velocity_planned"))),
    ("LNCHM003", "CRITICAL", "Maker Comment + 90s Crisp Demo", "Publish authentic Maker first comment with 90s crisp product demo", lambda c: bool(c.get("maker_first_comment_90s_demo"))),
    ("LNCHM004", "CRITICAL", "Zero Upvote-Ring Compliance", "Enforce 100% organic community outreach with zero upvote-ring spam", lambda c: bool(c.get("zero_upvote_ring_spam_compliant"))),
    ("LNCHM005", "CRITICAL", "5-Step Waitlist Activation Drip", "Execute automated 5-email Day-0/1/3/5/7 waitlist drip into workspace trial", lambda c: bool(c.get("waitlist_drip_5_touch_sequenced"))),
    ("LNCHM006", "CRITICAL", "Day-1 Founder Annual Offer CTA", "Pair trial with time-boxed 72h Founder Annual offer & clear ROI math", lambda c: bool(c.get("day1_annual_early_bird_cta"))),
    ("LNCHM007", "CRITICAL", "Interactive Sandbox < 60 Seconds", "Deliver zero-CC interactive sandbox in <= 60s from launch landing page", lambda c: bool(c.get("self_serve_sandbox_under_60s"))),
    ("LNCHM008", "CRITICAL", "Founder LinkedIn & X Distribution", "Ship synchronized founder LinkedIn, X, and Show HN technical launch posts", lambda c: bool(c.get("founder_linkedin_x_thread_paired"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_launch_arr(waitlist_signups: float, activation_pct: float, paid_conv_pct: float, annual_acv_usd: float) -> dict[str, Any]:
    signups = max(100.0, float(waitlist_signups))
    act_rate = min(80.0, max(1.0, float(activation_pct))) / 100.0
    conv_rate = min(50.0, max(0.5, float(paid_conv_pct))) / 100.0
    acv = max(48.0, float(annual_acv_usd))
    activated_users = round(signups * act_rate, 1)
    paid_customers = round(activated_users * conv_rate, 1)
    projected_launch_arr_usd = round(paid_customers * acv, 2)
    sha = hashlib.sha256(f"{signups:.1f}:{act_rate:.3f}:{conv_rate:.3f}:{projected_launch_arr_usd:.2f}".encode("utf-8")).hexdigest()
    return {"activated_workspaces": activated_users, "paid_customers": paid_customers, "projected_launch_arr_usd": projected_launch_arr_usd, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SaasLaunchWaitlist Mini (Product116 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-launch-arr", nargs=4, metavar=("WAITLIST_SIGNUPS", "ACTIVATION_PCT", "PAID_CONV_PCT", "ANNUAL_ACV_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_launch_arr:
        a, b, c, d = args.estimate_launch_arr
        print(json.dumps(estimate_launch_arr(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
