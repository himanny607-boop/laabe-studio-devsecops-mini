#!/usr/bin/env python3
"""PlgConversion Mini — Open-Source MIT Companion to Product106 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("PLGM001", "CRITICAL", "Fast Time-To-Value", "Deliver core SaaS aha-moment in <= 10 minutes of signup", lambda c: 0 < float(c.get("ttv_minutes_max", 999999)) <= 10.0),
    ("PLGM002", "CRITICAL", "Reverse Trial Active", "Grant 14-day Pro reverse trial on signup before Free downgrade", lambda c: bool(c.get("reverse_trial_armed"))),
    ("PLGM003", "CRITICAL", "Annual Discount Anchor", "Offer >= 17% (2+ months free) annual billing savings vs monthly", lambda c: float(c.get("annual_discount_pct", 0)) >= 17.0),
    ("PLGM004", "CRITICAL", "Paywall ROI Preview", "Display feature preview & quantified time-saved at upgrade paywall", lambda c: bool(c.get("paywall_roi_preview_shown"))),
    ("PLGM005", "CRITICAL", "80% Quota Soft Warn", "Trigger non-blocking upgrade nudge at 80% usage quota", lambda c: bool(c.get("usage_soft_warning_80pct"))),
    ("PLGM006", "CRITICAL", "Cardless Free Trial", "Allow frictionless trial start without upfront credit card", lambda c: bool(c.get("cardless_trial_enabled"))),
    ("PLGM007", "CRITICAL", "Graceful Downgrade", "Preserve user-created data read-only on downgrade without deletion", lambda c: bool(c.get("graceful_downgrade_safe"))),
    ("PLGM008", "CRITICAL", "Optimal Trial Window", "Keep B2B PLG trial duration <= 14 days for buyer urgency", lambda c: 0 < int(c.get("trial_length_days", 999999)) <= 14),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_plg_arr(monthly_signups: float, arpa_usd: float, trial_to_paid_pct: float, annual_mix_pct: float) -> dict[str, Any]:
    signups = max(50.0, float(monthly_signups))
    arpa = max(15.0, float(arpa_usd))
    conv = min(60.0, max(1.0, float(trial_to_paid_pct))) / 100.0
    ann_mix = min(95.0, max(5.0, float(annual_mix_pct))) / 100.0
    monthly_new_mrr = round(signups * conv * arpa * (1.0 + 0.28 * ann_mix), 2)
    annual_arr = round(monthly_new_mrr * 12.0, 2)
    sha = hashlib.sha256(f"{signups:.2f}:{arpa:.2f}:{conv:.4f}:{ann_mix:.4f}:{annual_arr:.2f}".encode("utf-8")).hexdigest()
    return {"monthly_new_mrr_usd": monthly_new_mrr, "annual_arr_lift_usd": annual_arr, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="PlgConversion Mini (Product106 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-plg", nargs=4, metavar=("MONTHLY_SIGNUPS", "ARPA_USD", "TRIAL_TO_PAID_PCT", "ANNUAL_MIX_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_plg:
        a, b, c, d = args.estimate_plg
        print(json.dumps(estimate_plg_arr(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
