#!/usr/bin/env python3
"""SaasWebinarSummitRoas Mini (Product113 Companion) — Open-Source MIT Companion to Product113 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("WEBNM001", "CRITICAL", "Live Show-Up Rate >= 40%", "Maintain registration-to-live-attendee show-up rate >= 40% via multi-channel reminders", lambda c: float(c.get("registration_to_showup_pct", 0)) >= 40.0),
    ("WEBNM002", "CRITICAL", "Auto-Attached ICS Calendar Hold", "Send instant .ics calendar invite with direct join URL immediately on registration", lambda c: bool(c.get("calendar_ics_auto_attached"))),
    ("WEBNM003", "CRITICAL", "24h / 1h / 10m Reminder Cadence", "Fire automated 24-hour, 1-hour, and 10-minute reminder emails", lambda c: bool(c.get("reminder_24h_1h_10m_active"))),
    ("WEBNM004", "CRITICAL", "Mid-Event Demo CTA <= 35 Min", "Introduce primary product demo/strategy-call CTA by minute <= 35 before late drop-offs", lambda c: 10 <= float(c.get("live_demo_cta_minute", 99)) <= 35.0),
    ("WEBNM005", "CRITICAL", "Segmented Replay vs No-Show", "Send tailored follow-up sequences for Live Attendees vs No-Shows within 2 hours", lambda c: bool(c.get("segmented_replay_drip_on"))),
    ("WEBNM006", "CRITICAL", "UTM & CRM Pipeline Attribution", "Sync UTM source, campaign, and attendance duration into CRM opportunities", lambda c: bool(c.get("utm_crm_attribution_synced"))),
    ("WEBNM007", "CRITICAL", "Work-Email ICP Validation", "Score and filter registrations by corporate domain & ICP firmographics before AE routing", lambda c: bool(c.get("work_email_icp_validated"))),
    ("WEBNM008", "CRITICAL", "Co-Host Summit Lead-Split Rules", "Define explicit partner co-marketing attribution & opt-in sharing rules before launch", lambda c: bool(c.get("cohost_partner_lead_split_on"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_webinar_roas(registrants: float, show_up_pct: float, demo_book_pct: float, acv_usd: float) -> dict[str, Any]:
    regs = max(20.0, float(registrants))
    show = min(90.0, max(5.0, float(show_up_pct))) / 100.0
    book = min(60.0, max(1.0, float(demo_book_pct))) / 100.0
    acv = max(500.0, float(acv_usd))
    attendees = round(regs * show, 1)
    qualified_demos = round(attendees * book, 1)
    pipeline_usd = round(qualified_demos * acv * 0.45, 2)
    closed_arr_usd = round(pipeline_usd * 0.24, 2)
    sha = hashlib.sha256(f"{regs:.1f}:{show:.3f}:{book:.3f}:{closed_arr_usd:.2f}".encode("utf-8")).hexdigest()
    return {"live_attendees": attendees, "qualified_demos": qualified_demos, "projected_pipeline_usd": pipeline_usd, "projected_closed_arr_usd": closed_arr_usd, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SaasWebinarSummitRoas Mini (Product113 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-webinar-roas", nargs=4, metavar=("REGISTRANTS", "SHOW_UP_PCT", "DEMO_BOOK_PCT", "ACV_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_webinar_roas:
        a, b, c, d = args.estimate_webinar_roas
        print(json.dumps(estimate_webinar_roas(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
