#!/usr/bin/env python3
"""Product92 MIT Mini — US Real Estate Agent & Airbnb Superhost Compliance & ROI Estimator."""
from __future__ import annotations

import argparse
import dataclasses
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
    Rule("REARM001", "CRITICAL", "Listing copy passes Fair Housing Act screening", lambda c: bool(c.get("fair_housing_copy_verified")) and not bool(c.get("prohibited_fair_housing_terms_found"))),
    Rule("REARM002", "CRITICAL", "STR zoning & transferable municipal permit verified", lambda c: bool(c.get("str_zoning_permit_verified"))),
    Rule("REARM003", "CRITICAL", "HOA CC&Rs permit <30-day stays (or no HOA restrictions)", lambda c: bool(c.get("hoa_str_allowed_or_no_hoa"))),
    Rule("REARM004", "CRITICAL", "Commercial STR liability insurance >= $1,000,000 active", lambda c: bool(c.get("commercial_str_insurance_active")) and int(c.get("liability_coverage_usd", 0)) >= 1_000_000),
    Rule("REARM005", "CRITICAL", "Debt Service Coverage Ratio (DSCR) >= 1.25x", lambda c: float(c.get("projected_dscr", 0.0)) >= 1.25),
    Rule("REARM006", "HIGH", "Cash-on-Cash Return >= 8.0% & Cap Rate >= 6.0%", lambda c: float(c.get("projected_coc_pct", 0.0)) >= 8.0 and float(c.get("projected_cap_rate_pct", 0.0)) >= 6.0),
    Rule("REARM007", "HIGH", "CapEx/maintenance reserve >= 8% & conservative <= 65% occupancy", lambda c: float(c.get("capex_maintenance_reserve_pct", 0.0)) >= 8.0 and float(c.get("underwritten_occupancy_pct", 100.0)) <= 65.0),
    Rule("REARM008", "HIGH", "Written agency disclosures & life-safety/smartlock verified", lambda c: bool(c.get("written_agency_disclosures_signed")) and bool(c.get("life_safety_and_smartlock_verified"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def estimate_str_roi(price: float, down_pct: float, rate_pct: float, adr: float, occ_pct: float) -> dict[str, Any]:
    down = price * (down_pct / 100.0)
    loan = max(0.0, price - down)
    cash = down + 28000.0
    r = (rate_pct / 100.0) / 12.0
    n = 360
    pi = 0.0 if loan == 0 else (loan / n if r == 0 else loan * (r * (1.0 + r) ** n) / ((1.0 + r) ** n - 1.0))
    debt = pi * 12.0
    gross = 365.0 * (occ_pct / 100.0) * adr
    noi = gross * 0.74 - 13760.0
    cf = noi - debt
    return {
        "gross_annual_usd": round(gross, 2),
        "noi_usd": round(noi, 2),
        "monthly_cash_flow_usd": round(cf / 12.0, 2),
        "cap_rate_pct": round((noi / max(1.0, price)) * 100.0, 2),
        "cash_on_cash_pct": round((cf / max(1.0, cash)) * 100.0, 2),
        "dscr": round(noi / max(1.0, debt), 2),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Product92 MIT Mini — US Realtor & Airbnb Superhost ROI Estimator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--estimate-roi", nargs=5, metavar=("PRICE", "DOWN_PCT", "RATE_PCT", "ADR", "OCC_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.estimate_roi:
        vals = [float(x) for x in args.estimate_roi]
        print(json.dumps(estimate_str_roi(*vals), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
