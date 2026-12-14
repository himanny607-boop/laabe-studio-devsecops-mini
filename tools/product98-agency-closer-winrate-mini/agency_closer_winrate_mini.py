#!/usr/bin/env python3
"""Product98 MIT Mini — US Agency Discovery Qualification & Win-Rate Validator."""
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
    Rule('CLSMM001', 'CRITICAL', 'BANT/MEDDIC pain & cost-of-inaction quantified before proposal', lambda c: bool(c.get('pain_cost_quantified'))),
    Rule('CLSMM002', 'CRITICAL', 'Economic buyer & procurement path confirmed on call #1', lambda c: bool(c.get('economic_buyer_identified'))),
    Rule('CLSMM003', 'CRITICAL', 'Zero unscheduled PDF proposals sent over email without live walkthrough', lambda c: bool(c.get('live_proposal_walkthrough'))),
    Rule('CLSMM004', 'CRITICAL', '3-tier Good/Better/Best anchoring presented top-down', lambda c: bool(c.get('three_tier_anchoring'))),
    Rule('CLSMM005', 'CRITICAL', 'Calendar invite for next decision step booked before hanging up', lambda c: bool(c.get('bamfam_calendar_locked'))),
    Rule('CLSMM006', 'CRITICAL', "ROI payback window modeled <= 90 days in buyer's own numbers", lambda c: 0 <= float(c.get('payback_days_max', 999999)) <= 90.0),
    Rule('CLSMM007', 'CRITICAL', 'Zero unreciprocated price discounts without scope or term trade', lambda c: bool(c.get('no_unreciprocated_discounts'))),
    Rule('CLSMM008', 'CRITICAL', 'Discovery calls recorded & timestamped for objection library tuning', lambda c: bool(c.get('call_recording_consent_logged'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_pipeline(calls_mo: float, show_pct: float, win_pct: float, deal_usd: float) -> dict[str, Any]:
    cp = max(1.0, float(calls_mo))
    sh = min(100.0, max(10.0, float(show_pct))) / 100.0
    wn = min(85.0, max(5.0, float(win_pct))) / 100.0
    dv = max(500.0, float(deal_usd))
    mo = round(cp * sh * wn * dv, 2)
    ann = round(mo * 12.0, 2)
    sha = hashlib.sha256(f"{cp:.1f}:{sh:.2f}:{wn:.2f}:{mo:.2f}".encode()).hexdigest()
    return {"monthly_new_revenue_usd": mo, "annual_new_revenue_usd": ann, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product98 MIT Mini — US Agency Discovery Closer & Win-Rate Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-pipeline", nargs=4, metavar=("CALLS_MO", "SHOW_PCT", "WIN_PCT", "DEAL_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.estimate_pipeline:
        cp, sh, wn, dv = args.estimate_pipeline
        print(json.dumps(estimate_pipeline(float(cp), float(sh), float(wn), float(dv)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
