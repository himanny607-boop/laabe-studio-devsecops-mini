#!/usr/bin/env python3
"""Product103 MIT Mini — US B2B Case Study, ROI Deck & Deal Velocity Validator."""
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
    Rule('DEALM001', 'CRITICAL', 'Anchor every case study headline on quantified dollar/time/NDR outcome', lambda c: bool(c.get('quantified_headline_roi_present'))),
    Rule('DEALM002', 'CRITICAL', 'Demonstrate enterprise payback period <= 90 days inside CFO business case', lambda c: 0 < float(c.get('cfo_payback_days_max', 999999)) <= 90.0),
    Rule('DEALM003', 'CRITICAL', 'Structure every story strictly as Challenge -> Intervention -> Verified Metrics', lambda c: bool(c.get('three_part_narrative_enforced'))),
    Rule('DEALM004', 'CRITICAL', 'Include named VP/C-suite quote with title & verifiable company segment', lambda c: bool(c.get('named_exec_testimonial_verified'))),
    Rule('DEALM005', 'CRITICAL', 'Attach 1-page SOC2/GDPR/Security trust snapshot to kill procurement stalls', lambda c: bool(c.get('security_procurement_onepager'))),
    Rule('DEALM006', 'CRITICAL', 'Provide 6-slide internal Champion Forward Deck for buying committee approval', lambda c: bool(c.get('champion_forward_deck_ready'))),
    Rule('DEALM007', 'CRITICAL', 'Maintain enterprise deal win-rate >= 28% when ROI case study is attached', lambda c: float(c.get('enterprise_win_rate_pct_min', 0)) >= 28.0),
    Rule('DEALM008', 'CRITICAL', 'Keep median enterprise sales cycle <= 45 days with proof pack', lambda c: 0 < float(c.get('median_sales_cycle_days_max', 999999)) <= 45.0)
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_deal_roi(pipeline_acv_usd: float, win_rate_pct: float, proof_lift_pct: float, cycle_reduction_pct: float) -> dict[str, Any]:
    pipe = max(1000.0, float(pipeline_acv_usd))
    win = min(80.0, max(1.0, float(win_rate_pct))) / 100.0
    lift = min(100.0, max(0.0, float(proof_lift_pct))) / 100.0
    cyc = min(60.0, max(0.0, float(cycle_reduction_pct))) / 100.0
    base = round(pipe * win, 2)
    proj = round(pipe * min(0.85, win * (1.0 + lift)) / max(0.4, 1.0 - cyc * 0.5), 2)
    sha = hashlib.sha256(f"{pipe:.2f}:{win:.4f}:{lift:.4f}:{cyc:.4f}:{proj:.2f}".encode("utf-8")).hexdigest()
    return {"baseline_won_arr_usd": base, "projected_won_arr_usd": proj, "net_new_arr_lift_usd": round(proj - base, 2), "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product103 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-deal", nargs=4, metavar=("PIPELINE_ACV", "WIN_RATE_PCT", "PROOF_LIFT_PCT", "CYCLE_CUT_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.estimate_deal:
        a, b, c, d = args.estimate_deal
        print(json.dumps(estimate_deal_roi(float(a), float(b), float(c), float(d)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
