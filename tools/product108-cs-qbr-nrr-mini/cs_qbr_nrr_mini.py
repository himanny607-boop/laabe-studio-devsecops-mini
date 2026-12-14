#!/usr/bin/env python3
"""CsQbrNrr Mini (Product108 Companion) — Open-Source MIT Companion to Product108 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ('CSNRM001', 'CRITICAL', 'Executive QBR Cadence >= 90d', 'Conduct executive QBR at least every <= 90 days for all Tier-1/Tier-2 ARR accounts', lambda c: 0 < float(c.get('qbr_cadence_days', 999999)) <= 90.0),
    ('CSNRM002', 'CRITICAL', 'T-90d Renewal Runway', 'Trigger renewal health & expansion review >= 90 days prior to contract end date', lambda c: float(c.get('renewal_runway_days', 0)) >= 90.0),
    ('CSNRM003', 'CRITICAL', 'Champion Multi-Threading >= 2', 'Maintain >= 2 active executive/champion contacts per account against turnover churn', lambda c: float(c.get('multi_threaded_contacts', 0)) >= 2.0),
    ('CSNRM004', 'CRITICAL', 'ROI Value Ledger Quantified', 'Present customer-specific ROI hours/USD impact slide on every QBR deck', lambda c: bool(c.get('roi_ledger_quantified'))),
    ('CSNRM005', 'CRITICAL', 'Auto-Renew & Escalator Clarity', 'Track uplift cap (5-8%) and 30d/60d notice windows cleanly in CRM & billing', lambda c: bool(c.get('renewal_uplift_notice_tracked'))),
    ('CSNRM006', 'CRITICAL', 'Red-Account Health Playbook', 'Trigger mandatory 48h CSM+Exec save plan when adoption or NPS drops below threshold', lambda c: bool(c.get('red_account_48h_save_plan'))),
    ('CSNRM007', 'CRITICAL', 'Seat Utilization Expansion Gate', 'Trigger seat/tier expansion offer automatically when license utilization >= 85%', lambda c: bool(c.get('seat_expansion_trigger_on'))),
    ('CSNRM008', 'CRITICAL', 'Zero Blind Discounting', 'Require multi-year commit, case-study, or seat expansion for any renewal concession', lambda c: bool(c.get('give_get_discount_guard'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_nrr(starting_arr_usd: float, gross_churn_pct: float, contraction_pct: float, expansion_pct: float) -> dict[str, Any]:
    arr = max(10000.0, float(starting_arr_usd))
    churn = min(60.0, max(0.0, float(gross_churn_pct))) / 100.0
    contr = min(50.0, max(0.0, float(contraction_pct))) / 100.0
    exp = min(150.0, max(0.0, float(expansion_pct))) / 100.0
    nrr_pct = round(max(0.0, (1.0 - churn - contr + exp) * 100.0), 2)
    ending_arr = round(arr * (nrr_pct / 100.0), 2)
    sha = hashlib.sha256(f"{arr:.2f}:{churn:.4f}:{contr:.4f}:{exp:.4f}:{ending_arr:.2f}".encode("utf-8")).hexdigest()
    return {"nrr_pct": nrr_pct, "ending_arr_usd": ending_arr, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="CsQbrNrr Mini (Product108 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-nrr", nargs=4, metavar=("STARTING_ARR_USD", "GROSS_CHURN_PCT", "CONTRACTION_PCT", "EXPANSION_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_nrr:
        a, b, c, d = args.estimate_nrr
        print(json.dumps(estimate_nrr(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
