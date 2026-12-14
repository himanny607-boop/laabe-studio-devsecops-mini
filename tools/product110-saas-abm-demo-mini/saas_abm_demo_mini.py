#!/usr/bin/env python3
"""SaasAbmDemo Mini (Product110 Companion) — Open-Source MIT Companion to Product110 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("ABMDM001", "CRITICAL", "SPF/DKIM/DMARC Domain Auth", "Enforce SPF, 2048-bit DKIM, and DMARC p=quarantine/reject on all outbound sending domains", lambda c: bool(c.get("spf_dkim_dmarc_strict"))),
    ("ABMDM002", "CRITICAL", "Daily Inbox Cap <= 35", "Cap automated cold sends per warmed mailbox at <= 35 emails/day", lambda c: 0 < float(c.get("daily_inbox_send_cap", 999)) <= 35.0),
    ("ABMDM003", "CRITICAL", "Hard Bounce Rate < 2%", "Verify emails via double validation so campaign bounce rate stays < 2.0%", lambda c: 0 <= float(c.get("bounce_rate_pct", 999)) < 2.0),
    ("ABMDM004", "CRITICAL", "Crisp <= 85-Word Touch 1", "Keep first cold email <= 85 words with 1 concrete pain observation and 1 soft CTA", lambda c: 0 < float(c.get("touch1_word_count", 999)) <= 85.0),
    ("ABMDM005", "CRITICAL", "Buying Signal Triggered", "Anchor outreach to a verified signal (hiring, G2 intent, funding, compliance deadline)", lambda c: bool(c.get("signal_trigger_verified"))),
    ("ABMDM006", "CRITICAL", "Multi-Threaded ABM >= 2", "Engage >= 2 personas per target account across Email + LinkedIn ABM", lambda c: float(c.get("abm_threads_min", 0)) >= 2.0),
    ("ABMDM007", "CRITICAL", "4-Min Value-First Demo Hook", "Show the buyer's core solved outcome within the first 4 minutes of product demo", lambda c: bool(c.get("demo_value_first_4m"))),
    ("ABMDM008", "CRITICAL", "BAMFAM Next Step Locked", "Book a meeting from a meeting live on screen before ending every qualified demo", lambda c: bool(c.get("next_step_bamfam_booked"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_pipeline(monthly_accounts: float, demo_book_pct: float, demo_close_pct: float, acv_usd: float) -> dict[str, Any]:
    accts = max(50.0, float(monthly_accounts))
    book_r = min(40.0, max(0.5, float(demo_book_pct))) / 100.0
    close_r = min(65.0, max(5.0, float(demo_close_pct))) / 100.0
    acv = max(1200.0, float(acv_usd))
    monthly_demos = round(accts * book_r, 1)
    monthly_new_arr = round(monthly_demos * close_r * acv, 2)
    annual_pipeline_arr = round(monthly_new_arr * 12.0, 2)
    sha = hashlib.sha256(f"{accts:.2f}:{book_r:.4f}:{close_r:.4f}:{annual_pipeline_arr:.2f}".encode("utf-8")).hexdigest()
    return {"projected_monthly_demos": monthly_demos, "monthly_new_arr_usd": monthly_new_arr, "annual_pipeline_arr_usd": annual_pipeline_arr, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SaasAbmDemo Mini (Product110 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-pipeline", nargs=4, metavar=("MONTHLY_ACCOUNTS", "DEMO_BOOK_PCT", "DEMO_CLOSE_PCT", "ACV_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_pipeline:
        a, b, c, d = args.estimate_pipeline
        print(json.dumps(estimate_pipeline(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
