#!/usr/bin/env python3
"""EnterpriseDealMap Mini (Product109 Companion) — Open-Source MIT Companion to Product109 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ('ESDMM001', 'CRITICAL', 'MEDDPICC Metrics Quantified', 'Quantify concrete annual USD pain or revenue uplift inside discovery notes before demo', lambda c: bool(c.get('meddpicc_metrics_quantified'))),
    ('ESDMM002', 'CRITICAL', 'Economic Buyer Direct Access', 'Secure direct Economic Buyer alignment prior to technical POC kick-off', lambda c: bool(c.get('economic_buyer_engaged'))),
    ('ESDMM003', 'CRITICAL', 'Shared Mutual Action Plan (MAP)', 'Publish mutual dated milestone plan covering Security, Legal, Procurement, and Go-Live', lambda c: bool(c.get('shared_map_published'))),
    ('ESDMM004', 'CRITICAL', 'Give-Get Discount Discipline', 'Require multi-year commit, upfront annual billing, or case-study rights for any discount', lambda c: bool(c.get('give_get_concession_enforced'))),
    ('ESDMM005', 'CRITICAL', 'Paper Process Mapped T-45d', 'Map exact MSA, DPA, InfoSec, and PO approval chain >= 45 days before target close', lambda c: float(c.get('paper_process_lead_days', 0)) >= 45.0),
    ('ESDMM006', 'CRITICAL', 'Liability Cap & Indemnity Guard', 'Enforce pre-approved MSA fallback cap (12-mo fees / 2x supercap) on redlines', lambda c: bool(c.get('msa_liability_cap_guarded'))),
    ('ESDMM007', 'CRITICAL', 'InfoSec Pre-Packaged Trust Vault', 'Deliver SOC2/ISO/DPA/pen-test bundle in Day-1 follow-up to cut security review >= 50%', lambda c: bool(c.get('infosec_trust_packet_sent'))),
    ('ESDMM008', 'CRITICAL', 'Compelling Event Verified', 'Tie go-live date to hard external deadline (audit, contract expiry, board mandate)', lambda c: bool(c.get('compelling_event_verified'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_deal(pipeline_usd: float, base_win_pct: float, map_uplift_pct: float, cycle_days: float) -> dict[str, Any]:
    pipe = max(50000.0, float(pipeline_usd))
    base_w = min(80.0, max(5.0, float(base_win_pct))) / 100.0
    uplift = min(40.0, max(0.0, float(map_uplift_pct))) / 100.0
    days = max(14.0, float(cycle_days))
    new_win_pct = round(min(95.0, (base_w + uplift) * 100.0), 2)
    compressed_days = round(days * 0.72, 1)
    expected_closed_arr = round(pipe * (new_win_pct / 100.0), 2)
    sha = hashlib.sha256(f"{pipe:.2f}:{base_w:.4f}:{uplift:.4f}:{expected_closed_arr:.2f}".encode("utf-8")).hexdigest()
    return {"projected_win_rate_pct": new_win_pct, "compressed_cycle_days": compressed_days, "expected_closed_arr_usd": expected_closed_arr, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="EnterpriseDealMap Mini (Product109 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-deal", nargs=4, metavar=("PIPELINE_USD", "BASE_WIN_PCT", "MAP_UPLIFT_PCT", "CYCLE_DAYS"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_deal:
        a, b, c, d = args.estimate_deal
        print(json.dumps(estimate_deal(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
