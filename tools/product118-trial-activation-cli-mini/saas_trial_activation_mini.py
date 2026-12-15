#!/usr/bin/env python3
"""SaasTrialActivation Mini (Product118 Companion) — Open-Source MIT Companion to Product118 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("ACTVM001", "CRITICAL", "Explicit Product Aha Event Defined", "Define a measurable customer value-moment Aha event in telemetry", lambda c: bool(c.get("aha_event_explicitly_defined"))),
    ("ACTVM002", "CRITICAL", "Time-to-First-Value <= 5 Minutes", "Deliver first meaningful output within <= 5.0 minutes of signup", lambda c: 0 < float(c.get("max_time_to_first_value_minutes", 999)) <= 5.0),
    ("ACTVM003", "CRITICAL", "Onboarding Checklist <= 5 Steps", "Cap Day-0 onboarding checklist at <= 5 items with endowed progress", lambda c: 0 < float(c.get("max_onboarding_checklist_steps", 999)) <= 5.0),
    ("ACTVM004", "CRITICAL", "1-Click Sample Dataset Seeded", "Pre-populate trial workspaces with sample data and 1-click reset", lambda c: bool(c.get("one_click_sample_data_seeded"))),
    ("ACTVM005", "CRITICAL", "Google / Microsoft SSO Signup On", "Offer frictionless Google Workspace & Microsoft Entra SSO signup", lambda c: bool(c.get("sso_google_oauth_signup_on"))),
    ("ACTVM006", "CRITICAL", "Behavior-Triggered In-App Nudges", "Fire tooltips strictly on behavioral stall signals rather than timers", lambda c: bool(c.get("behavior_triggered_nudges_on"))),
    ("ACTVM007", "CRITICAL", "Actionable Empty-State Primary CTA", "Provide 1-click template CTA inside every empty workspace state", lambda c: bool(c.get("empty_states_have_primary_cta"))),
    ("ACTVM008", "CRITICAL", "Day-7 Activation Rate >= 35% Floor", "Achieve >= 35% Day-7 cohort activation rate on B2B free trials", lambda c: float(c.get("day7_activation_rate_pct", 0)) >= 35.0),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_trial_mrr(monthly_signups: float, activation_pct: float, paid_conv_pct: float, arpa_usd: float) -> dict[str, Any]:
    signups = max(10.0, float(monthly_signups))
    act = min(95.0, max(1.0, float(activation_pct))) / 100.0
    conv = min(80.0, max(1.0, float(paid_conv_pct))) / 100.0
    arpa = max(10.0, float(arpa_usd))
    mrr = round(signups * act * conv * arpa, 2)
    arr = round(mrr * 12.0, 2)
    sha = hashlib.sha256(f"{signups:.1f}:{act:.3f}:{conv:.3f}:{arr:.2f}".encode("utf-8")).hexdigest()
    return {"monthly_new_mrr_usd": mrr, "annualized_new_arr_usd": arr, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SaasTrialActivation Mini (Product118 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-trial-mrr", nargs=4, metavar=("MONTHLY_SIGNUPS", "ACTIVATION_PCT", "PAID_CONV_PCT", "ARPA_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_trial_mrr:
        a, b, c, d = args.estimate_trial_mrr
        print(json.dumps(estimate_trial_mrr(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
