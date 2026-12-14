#!/usr/bin/env python3
"""LS-225 MIT Mini: US LLC & S-Corp Stripe/QuickBooks/Xero Bookkeeping Validator (8 Rules)."""
from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path
from typing import Any, Callable

CATEGORIES: dict[str, tuple[str, int, tuple[str, ...]]] = {
    "SOFTWARE_CLOUD": ("Line 27a - Software & Cloud", 100, ("aws", "cloudflare", "vercel", "github", "openai", "anthropic", "supabase")),
    "CONTRACT_LABOR": ("Line 11 - Contract Labor (1099)", 100, ("upwork", "contractor", "freelancer", "1099")),
    "MERCHANT_FEES": ("Line 10 - Merchant Fees", 100, ("stripe fee", "paypal fee", "wise fee", "lemon squeezy fee")),
    "LEGAL_PROFESSIONAL": ("Line 17 - Legal & CPA", 100, ("cpa", "attorney", "quickbooks", "xero", "gusto")),
    "BUSINESS_MEALS": ("Line 24b - Meals (50%)", 50, ("client lunch", "client dinner", "business meal")),
    "ADVERTISING": ("Line 8 - Advertising", 100, ("google ads", "meta ads", "linkedin ads", "sponsor")),
    "TRAVEL": ("Line 24a - Travel", 100, ("delta", "united airlines", "marriott", "conference flight")),
    "OFFICE_SUPPLIES": ("Line 18 - Office Expense", 100, ("staples", "office depot", "monitor", "keyboard")),
    "INSURANCE": ("Line 15 - Insurance", 100, ("hiscox", "cyber insurance", "general liability", "vouch")),
    "TELECOM_INTERNET": ("Line 25 - Utilities & Telecom", 100, ("comcast", "verizon", "starlink", "twilio")),
    "PAYROLL_OFFICER_W2": ("1120-S Line 7 - Officer W2", 100, ("officer payroll", "w2 salary", "gusto payroll")),
    "PERSONAL_COMMINGLED": ("FLAGGED - Non-Deductible Personal", 0, ("grocery", "netflix personal", "personal rent")),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("BKTXM001", "CRITICAL", "Dedicated business bank & card (zero personal commingling)", lambda c: bool(c.get("dedicated_business_bank_only")) and not bool(c.get("personal_commingling_detected"))),
    Rule("BKTXM002", "CRITICAL", "Stripe gross revenue separated from fees & refunds", lambda c: bool(c.get("stripe_gross_fee_split_enabled"))),
    Rule("BKTXM003", "CRITICAL", "Integer-cent ledger math with variance <= 1 cent", lambda c: bool(c.get("integer_cent_ledger_enforced")) and int(c.get("max_reconcile_variance_cents", 999)) <= 1),
    Rule("BKTXM004", "HIGH", "Business meals strictly capped at 50% deductibility", lambda c: int(c.get("meals_deduction_pct", 100)) == 50),
    Rule("BKTXM005", "CRITICAL", "US contractor W-9 & $600+ 1099-NEC tracking active", lambda c: bool(c.get("contractor_1099_nec_tracker_enabled"))),
    Rule("BKTXM006", "CRITICAL", "S-Corp reasonable W-2 salary payroll active (30%-70%)", lambda c: (c.get("entity_type") != "SCORP") or (30 <= int(c.get("scorp_reasonable_salary_pct", 0)) <= 70 and bool(c.get("scorp_w2_payroll_active")))),
    Rule("BKTXM007", "CRITICAL", "Quarterly 1040-ES safe-harbor tax reserve >= 100%", lambda c: bool(c.get("quarterly_tax_reserve_enabled")) and int(c.get("safe_harbor_prior_tax_pct", 0)) >= 100),
    Rule("BKTXM008", "HIGH", "7-year immutable ledger & receipt retention (>= $75)", lambda c: int(c.get("record_retention_years", 0)) >= 7 and bool(c.get("receipt_capture_75usd_enforced"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def categorize_expense(vendor: str, amount_cents: int) -> dict[str, Any]:
    hay = vendor.lower()
    abs_c = abs(int(amount_cents))
    for cat, (line, pct, kws) in CATEGORIES.items():
        if any(k in hay for k in kws):
            return {
                "vendor": vendor,
                "category": cat,
                "irs_line": line,
                "deductible_pct": pct,
                "deductible_cents": int(round(abs_c * pct / 100.0)),
                "receipt_required": abs_c >= 7500 and cat != "PERSONAL_COMMINGLED",
            }
    return {"vendor": vendor, "category": "UNCATEGORIZED_REVIEW", "irs_line": "Suspense", "deductible_pct": 0, "deductible_cents": 0, "receipt_required": abs_c >= 7500}


def calc_quarterly_tax_cents(net_profit_cents: int, entity_type: str = "LLC") -> dict[str, Any]:
    p = max(0, int(net_profit_cents))
    et = entity_type.upper()
    if et == "SCORP":
        sal = int(p * 0.45)
        payroll = int(round(min(sal, 18450000) * 0.124 + sal * 0.029))
    else:
        se_base = int(round(p * 0.9235))
        payroll = int(round(min(se_base, 18450000) * 0.124 + se_base * 0.029))
    qbi = int(round(max(0, p - (payroll // 2)) * 0.20))
    fed = int(round(max(0, p - 1575000 - qbi) * 0.22))
    total = payroll + fed
    return {"entity_type": et, "net_profit_cents": p, "se_or_fica_cents": payroll, "qbi_cents": qbi, "annual_fed_est_cents": total, "quarterly_1040es_cents": (total + 3) // 4}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LS-225 MIT Mini: US LLC & S-Corp Bookkeeping Validator")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--categorize", nargs=2, metavar=("VENDOR", "AMOUNT_CENTS"))
    ap.add_argument("--calc-quarterly-tax", nargs=2, metavar=("NET_PROFIT_CENTS", "ENTITY"))
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.categorize:
        print(json.dumps(categorize_expense(args.categorize[0], int(args.categorize[1])), indent=2))
        return 0
    if args.calc_quarterly_tax:
        print(json.dumps(calc_quarterly_tax_cents(int(args.calc_quarterly_tax[0]), args.calc_quarterly_tax[1]), indent=2))
        return 0
    if args.audit:
        cfg = json.loads(Path(args.audit).read_text(encoding="utf-8"))
        f = audit_config(cfg)
        print(json.dumps({"findings": f, "score": max(0, 100 - len(f) * 12)}, indent=2))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
