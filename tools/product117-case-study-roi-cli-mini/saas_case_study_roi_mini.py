#!/usr/bin/env python3
"""SaasCaseStudyRoi Mini (Product117 Companion) — Open-Source MIT Companion to Product117 ($12)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
RULES = [
    ("PROOFM001", "CRITICAL", "Quantified Before/After Delta", "Anchor every case study headline on verified before/after ROI delta", lambda c: bool(c.get("quantified_before_after_delta"))),
    ("PROOFM002", "CRITICAL", "Proven CFO Payback <= 90 Days", "Demonstrate net payback <= 90 days in vertical ROI decks", lambda c: 0 < float(c.get("max_cfo_payback_days", 999)) <= 90.0),
    ("PROOFM003", "CRITICAL", "Vertical-Segmented Proof Decks", "Segment ROI decks & case studies by target buyer vertical", lambda c: bool(c.get("vertical_benchmark_segmented"))),
    ("PROOFM004", "CRITICAL", "Named Executive Quote Approved", "Pair metrics with an approved named VP/CXO quote", lambda c: bool(c.get("named_exec_quote_approved"))),
    ("PROOFM005", "CRITICAL", "1-Page Forwardable Champion Memo", "Provide a 1-page business case forwardable directly to CFO/CEO", lambda c: bool(c.get("champion_1pager_forwardable"))),
    ("PROOFM006", "CRITICAL", "90-Second Video Proof Indexed", "Include 90s timestamped customer win clips indexed by objection", lambda c: bool(c.get("video_90s_proof_clip_indexed"))),
    ("PROOFM007", "CRITICAL", "SOC 2 & Security Trust Snapshot", "Embed SOC 2 Type II & DPA trust proof inside every enterprise deck", lambda c: bool(c.get("soc2_security_trust_box_included"))),
    ("PROOFM008", "CRITICAL", "Verified Go-Live Timeline Proof", "Show concrete customer kickoff-to-value milestones in every deck", lambda c: bool(c.get("implementation_timeline_proven"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def estimate_proof_pipeline(monthly_opps: float, win_rate_pct: float, lift_pct: float, annual_acv_usd: float) -> dict[str, Any]:
    opps = max(1.0, float(monthly_opps))
    base_wr = min(80.0, max(1.0, float(win_rate_pct))) / 100.0
    lift = min(100.0, max(1.0, float(lift_pct))) / 100.0
    acv = max(500.0, float(annual_acv_usd))
    base_wins = opps * base_wr
    new_wins = opps * min(0.95, base_wr * (1.0 + lift))
    inc_arr = round((new_wins - base_wins) * 12.0 * acv, 2)
    sha = hashlib.sha256(f"{opps:.1f}:{base_wr:.3f}:{lift:.3f}:{inc_arr:.2f}".encode("utf-8")).hexdigest()
    return {"lifted_win_rate_pct": round(min(95.0, base_wr * (1.0 + lift) * 100.0), 2), "incremental_annual_arr_usd": inc_arr, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SaasCaseStudyRoi Mini (Product117 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-proof-pipeline", nargs=4, metavar=("MONTHLY_OPPS", "WIN_RATE_PCT", "LIFT_PCT", "ANNUAL_ACV_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    if args.estimate_proof_pipeline:
        a, b, c, d = args.estimate_proof_pipeline
        print(json.dumps(estimate_proof_pipeline(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
