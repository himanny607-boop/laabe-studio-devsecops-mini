#!/usr/bin/env python3
"""Product96 MIT Mini — US LinkedIn & Cold B2B Outbound Deliverability & Pipeline Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("OUTMM001", "CRITICAL", "SPF, 2048-bit DKIM & enforced DMARC aligned", lambda c: bool(c.get("spf_dkim_dmarc_aligned"))),
    Rule("OUTMM002", "CRITICAL", "Custom tracking domain or zero tracking pixel on touch-1", lambda c: bool(c.get("custom_tracking_or_no_pixel"))),
    Rule("OUTMM003", "CRITICAL", "Daily sends per inbox capped <= 35 emails/day", lambda c: int(c.get("daily_sends_per_inbox_max", 999)) <= 35),
    Rule("OUTMM004", "CRITICAL", "Hard bounce rate strictly < 2.0% pre-verified", lambda c: float(c.get("hard_bounce_rate_pct_max", 99.0)) < 2.0),
    Rule("OUTMM005", "CRITICAL", "Touch-1 copy <= 85 words with soft interest CTA", lambda c: int(c.get("touch1_word_count_max", 999)) <= 85),
    Rule("OUTMM006", "HIGH", "Secondary lookalike domain isolated from primary domain", lambda c: bool(c.get("secondary_domain_isolated"))),
    Rule("OUTMM007", "HIGH", "CAN-SPAM opt-out & CRM suppression list synced", lambda c: bool(c.get("canspam_optout_present"))),
    Rule("OUTMM008", "HIGH", "SHA-256 tamper seal generated on outbound ROI ledger", lambda c: bool(c.get("outbound_ledger_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_pipeline(prospects: float, pos_reply_pct: float, book_pct: float, close_pct: float, acv_usd: float = 18000.0) -> dict[str, Any]:
    pr = max(50.0, float(prospects))
    rp = min(30.0, max(0.1, float(pos_reply_pct))) / 100.0
    bk = min(100.0, max(1.0, float(book_pct))) / 100.0
    cl = min(100.0, max(1.0, float(close_pct))) / 100.0
    won = pr * rp * bk * cl * max(500.0, float(acv_usd))
    sha = hashlib.sha256(f"{pr:.0f}:{rp:.4f}:{won:.2f}".encode()).hexdigest()
    return {
        "monthly_prospects": round(pr, 0),
        "meetings_booked_monthly": round(pr * rp * bk, 1),
        "monthly_closed_won_usd": round(won, 2),
        "annual_closed_won_usd": round(won * 12.0, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product96 MIT Mini — B2B Outbound Pipeline Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-pipeline", nargs=4, metavar=("PROSPECTS", "POS_REPLY_PCT", "BOOK_PCT", "CLOSE_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.estimate_pipeline:
        pr, rp, bk, cl = args.estimate_pipeline
        print(json.dumps(estimate_pipeline(float(pr), float(rp), float(bk), float(cl)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
