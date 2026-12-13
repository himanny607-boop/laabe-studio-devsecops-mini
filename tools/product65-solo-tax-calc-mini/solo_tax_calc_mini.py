#!/usr/bin/env python3
"""Solo Tax Calc Mini (MIT) — Schedule C SE Tax, QBI 20% & Quarterly 1040-ES Estimator."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

RULES = [
    ("TAXM001", "HIGH", "Expense >= $75 missing itemized receipt"),
    ("TAXM002", "CRITICAL", "Personal account used for LLC business expense"),
    ("TAXM003", "CRITICAL", "US contractor paid >= $600 without 1099-NEC filed"),
    ("TAXM004", "HIGH", "100% business-use vehicle deduction claimed"),
]


def estimate_mini(gross: float, expenses: float, home_office_sqft: float = 0.0, solo_401k: float = 0.0) -> dict[str, Any]:
    ho = min(max(0.0, home_office_sqft), 300.0) * 5.0
    net = max(0.0, gross - expenses - ho)
    se_earn = net * 0.9235
    se_tax = min(se_earn, 176_100.0) * 0.124 + se_earn * 0.029
    half_se = se_tax * 0.5
    k401 = min(max(0.0, solo_401k), min(70_000.0, max(0.0, net - half_se)))
    agi = max(0.0, net - half_se - k401)
    pre_qbi = max(0.0, agi - 15_000.0)
    qbi = min(max(0.0, (net - half_se - k401) * 0.20), pre_qbi * 0.20)
    taxable = max(0.0, pre_qbi - qbi)
    fed = taxable * 0.22 if taxable > 48_475 else taxable * 0.12
    qtr_1040es = ((se_tax + fed) * 0.90) / 4.0
    return {
        "tool": "solo_tax_calc_mini",
        "net_schedule_c": round(net, 2),
        "self_employment_tax": round(se_tax, 2),
        "qbi_deduction": round(qbi, 2),
        "est_federal_tax": round(fed, 2),
        "quarterly_1040es": round(qtr_1040es, 2),
    }


def check_expense_row(row: dict[str, Any]) -> list[str]:
    hits: list[str] = []
    amt = float(row.get("amount_usd", 0))
    if amt >= 75.0 and not row.get("has_receipt", False):
        hits.append("TAXM001")
    if "personal" in str(row.get("account_type", "")).lower():
        hits.append("TAXM002")
    if row.get("contractor_us") and amt >= 600.0 and not row.get("filed_1099"):
        hits.append("TAXM003")
    if str(row.get("category", "")).lower() == "auto" and float(row.get("business_use_pct", 0)) >= 100.0:
        hits.append("TAXM004")
    return hits


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Solo Tax Calc Mini (MIT)")
    p.add_argument("--gross", type=float)
    p.add_argument("--expenses", type=float, default=0.0)
    p.add_argument("--home-office-sqft", type=float, default=0.0)
    p.add_argument("--solo-401k", type=float, default=0.0)
    p.add_argument("--list-rules", action="store_true")
    args = p.parse_args(argv)
    if args.list_rules:
        for rid, sev, title in RULES:
            print(f"{rid} [{sev}] — {title}")
        return 0
    if args.gross is None:
        p.print_help()
        return 1
    print(json.dumps(estimate_mini(args.gross, args.expenses, args.home_office_sqft, args.solo_401k), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
