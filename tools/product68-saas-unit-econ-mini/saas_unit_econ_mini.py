#!/usr/bin/env python3
"""SaaSUnitEcon Mini — MIT Open-Source SaaS Pricing, Churn & NRR Calculator (Product68 Companion)."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

VERSION = "1.0.0"

RULES = [
    ("UEM001", "critical", "LTV:CAC below 3.0x sustainable threshold"),
    ("UEM002", "high", "CAC payback period exceeds 18 months"),
    ("UEM003", "critical", "Monthly gross churn exceeds 3.0%"),
    ("UEM004", "high", "Annual GRR below 85% floor"),
    ("UEM005", "high", "Annual NRR below 100%"),
    ("UEM006", "high", "SaaS gross margin below 70%"),
    ("UEM007", "medium", "Quick Ratio below 2.0x"),
    ("UEM008", "high", "Rule of 40 below 40%"),
]


def evaluate_unit_economics(
    mrr: float,
    arpa: float,
    churn_pct: float,
    expansion_pct: float,
    gross_margin_pct: float,
    cac: float,
    new_customers: float = 15.0,
    monthly_burn: float = 0.0,
) -> dict[str, Any]:
    if mrr < 0 or arpa <= 0 or gross_margin_pct <= 0 or gross_margin_pct > 100 or cac <= 0:
        raise ValueError("Invalid SaaS inputs")
    ch = max(0.0, churn_pct) / 100.0
    ex = max(0.0, expansion_pct) / 100.0
    gm = gross_margin_pct / 100.0

    grr = min(100.0, ((1.0 - ch) ** 12) * 100.0)
    nrr = ((1.0 + ex - ch) ** 12) * 100.0
    ltv = (arpa * gm) / max(ch, 1.0 / 60.0)
    ltv_cac = ltv / cac
    payback = cac / (arpa * gm)
    churn_mrr = mrr * ch
    qr = ((new_customers * arpa + mrr * ex) / churn_mrr) if churn_mrr > 0 else 99.0

    cur = mrr
    for _ in range(12):
        cur = max(0.0, cur - cur * ch + cur * ex + new_customers * arpa)
    yoy = (((cur * 12.0) - (mrr * 12.0)) / (mrr * 12.0) * 100.0) if mrr > 0 else 100.0
    fcf = -(monthly_burn / mrr * 100.0) if (mrr > 0 and monthly_burn > 0) else 0.0
    r40 = yoy + fcf

    findings: list[dict[str, str]] = []
    if ltv_cac < 3.0:
        findings.append({"rule_id": "UEM001", "severity": "critical", "detail": f"LTV:CAC={ltv_cac:.2f}x"})
    if payback > 18.0:
        findings.append({"rule_id": "UEM002", "severity": "high", "detail": f"Payback={payback:.1f}mo"})
    if churn_pct > 3.0:
        findings.append({"rule_id": "UEM003", "severity": "critical", "detail": f"Churn={churn_pct:.1f}%"})
    if grr < 85.0:
        findings.append({"rule_id": "UEM004", "severity": "high", "detail": f"GRR={grr:.1f}%"})
    if nrr < 100.0:
        findings.append({"rule_id": "UEM005", "severity": "high", "detail": f"NRR={nrr:.1f}%"})
    if gross_margin_pct < 70.0:
        findings.append({"rule_id": "UEM006", "severity": "high", "detail": f"GM={gross_margin_pct:.1f}%"})
    if qr < 2.0:
        findings.append({"rule_id": "UEM007", "severity": "medium", "detail": f"QR={qr:.2f}x"})
    if r40 < 40.0:
        findings.append({"rule_id": "UEM008", "severity": "high", "detail": f"R40={r40:.1f}%"})

    return {
        "tool": "saas_unit_econ_mini",
        "version": VERSION,
        "month_12_arr": round(cur * 12.0, 2),
        "ltv": round(ltv, 2),
        "ltv_to_cac": round(ltv_cac, 2),
        "cac_payback_months": round(payback, 2),
        "annual_grr_pct": round(grr, 2),
        "annual_nrr_pct": round(nrr, 2),
        "quick_ratio": round(qr, 2),
        "rule_of_40": round(r40, 2),
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="saas_unit_econ_mini.py")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--mrr", type=float, default=20000.0)
    p.add_argument("--arpa", type=float, default=120.0)
    p.add_argument("--churn", type=float, default=1.2)
    p.add_argument("--expansion", type=float, default=2.2)
    p.add_argument("--gross-margin", type=float, default=80.0)
    p.add_argument("--cac", type=float, default=450.0)
    p.add_argument("--new-customers", type=float, default=20.0)
    p.add_argument("--burn", type=float, default=0.0)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    if args.list_rules:
        for rid, sev, desc in RULES:
            print(f"{rid} [{sev.upper():8}] {desc}")
        return 0
    res = evaluate_unit_economics(args.mrr, args.arpa, args.churn, args.expansion, args.gross_margin, args.cac, args.new_customers, args.burn)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"ARR12=${res['month_12_arr']:,.2f} LTV:CAC={res['ltv_to_cac']}x NRR={res['annual_nrr_pct']}% Findings={len(res['findings'])}")
    return 1 if res["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
