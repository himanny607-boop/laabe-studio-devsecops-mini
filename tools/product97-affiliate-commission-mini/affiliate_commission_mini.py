#!/usr/bin/env python3
"""Product97 MIT Mini — US SaaS & Creator Affiliate Governance & Commission ROI Validator."""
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
    Rule('AFFMM001', 'CRITICAL', 'Self-referral purchases blocked automatically', lambda c: bool(c.get('self_referral_blocked'))),
    Rule('AFFMM002', 'CRITICAL', 'Paid brand-keyword PPC bidding banned in terms', lambda c: bool(c.get('brand_ppc_bidding_banned'))),
    Rule('AFFMM003', 'CRITICAL', 'W-9 / W-8BEN tax form gated before first payout', lambda c: bool(c.get('tax_form_w9_w8ben_gated'))),
    Rule('AFFMM004', 'CRITICAL', 'Refund & chargeback clawback window >= 30 days', lambda c: float(c.get('clawback_window_days_min', -1)) >= 30),
    Rule('AFFMM005', 'CRITICAL', 'FTC #ad / #affiliate disclosure required', lambda c: bool(c.get('ftc_disclosure_mandated'))),
    Rule('AFFMM006', 'HIGH', 'Recurring commission capped <= 35% of net collected', lambda c: float(c.get('recurring_commission_pct_max', 999999)) <= 35.0),
    Rule('AFFMM007', 'HIGH', 'Coupon extension scraping sites excluded from credit', lambda c: bool(c.get('coupon_extension_excluded'))),
    Rule('AFFMM008', 'HIGH', 'SHA-256 tamper seal generated on commission payout ledger', lambda c: bool(c.get('affiliate_ledger_sha256_sealed'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_program(partners: float, sales_per_partner: float, acv_usd: float, comm_pct: float) -> dict[str, Any]:
    ap = max(1.0, float(partners))
    sp = max(0.1, float(sales_per_partner))
    acv = max(10.0, float(acv_usd))
    cm = min(50.0, max(5.0, float(comm_pct))) / 100.0
    gross = ap * sp * acv
    net_mo = gross * (1.0 - cm)
    sha = hashlib.sha256(f"{ap:.0f}:{sp:.2f}:{net_mo:.2f}".encode()).hexdigest()
    return {
        "active_partners": round(ap, 0),
        "monthly_gross_revenue_usd": round(gross, 2),
        "monthly_net_retained_usd": round(net_mo, 2),
        "annual_net_retained_usd": round(net_mo * 12.0, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product97 MIT Mini — US SaaS & Creator Affiliate Governance & Commission ROI Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-program", nargs=4, metavar=("PARTNERS", "SALES_PER_PARTNER", "ACV_USD", "COMM_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    val = getattr(args, "estimate_program")
    if val:
        ap, sp, ac, cm = val
        print(json.dumps(estimate_program(float(ap), float(sp), float(ac), float(cm)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
