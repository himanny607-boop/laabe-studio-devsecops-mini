#!/usr/bin/env python3
"""LS-222 MIT Mini: US Sales Tax Nexus & EU VAT OSS Validator (8 Rules)."""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
from pathlib import Path
from typing import Any, Callable

US_THRESHOLDS: dict[str, tuple[int, int | None]] = {
    "CA": (500000, None), "TX": (500000, None), "NY": (500000, 100), "FL": (100000, None),
    "WA": (100000, None), "IL": (100000, None), "PA": (100000, None), "OH": (100000, 200),
    "GA": (100000, 200), "NC": (100000, None), "NJ": (100000, 200), "VA": (100000, 200),
    "CO": (100000, None), "AZ": (100000, None), "MA": (100000, None), "MI": (100000, 200),
    "MN": (100000, 200), "TN": (100000, None), "WI": (100000, None), "IN": (100000, None),
    "OR": (0, None), "NH": (0, None), "MT": (0, None), "DE": (0, None),
}

EU_RATES: dict[str, float] = {
    "AT": 20.0, "BE": 21.0, "BG": 20.0, "HR": 25.0, "CY": 19.0, "CZ": 21.0,
    "DK": 25.0, "EE": 24.0, "FI": 25.5, "FR": 20.0, "DE": 19.0, "EL": 24.0,
    "HU": 27.0, "IE": 23.0, "IT": 22.0, "LV": 21.0, "LT": 21.0, "LU": 17.0,
    "MT": 18.0, "NL": 21.0, "PL": 23.0, "PT": 23.0, "RO": 19.0, "SK": 23.0,
    "SI": 22.0, "ES": 21.0, "SE": 25.0,
}

EU_VAT_RE = re.compile(r"^(AT|BE|BG|CY|CZ|DE|DK|EE|EL|ES|FI|FR|HR|HU|IE|IT|LT|LU|LV|MT|NL|PL|PT|RO|SE|SI|SK)[A-Z0-9]{8,12}$")


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("TAXNM001", "CRITICAL", "50-State economic nexus rolling 12-month tracker enabled", lambda c: bool(c.get("us_nexus_rolling_tracker_enabled"))),
    Rule("TAXNM002", "HIGH", "Pre-nexus warning threshold <= 80%", lambda c: 0 < int(c.get("nexus_alert_pct", 100)) <= 80),
    Rule("TAXNM003", "CRITICAL", "Marketplace facilitator tax separated from direct filings", lambda c: bool(c.get("marketplace_facilitator_tax_split"))),
    Rule("TAXNM004", "CRITICAL", "EU EUR 10,000 OSS cross-border B2C threshold monitored", lambda c: bool(c.get("eu_oss_threshold_monitor_enabled"))),
    Rule("TAXNM005", "CRITICAL", "At least 2 EU customer location evidence items retained", lambda c: int(c.get("eu_location_evidence_count", 0)) >= 2),
    Rule("TAXNM006", "CRITICAL", "10-year EU VAT OSS record retention enabled", lambda c: int(c.get("eu_vat_retention_years", 0)) >= 10),
    Rule("TAXNM007", "CRITICAL", "VIES B2B VAT validation enforced for Reverse Charge", lambda c: bool(c.get("vies_b2b_validation_enabled"))),
    Rule("TAXNM008", "CRITICAL", "Integer-cent tax ledger with filing variance <= 1 cent", lambda c: bool(c.get("integer_cent_math_enforced")) and int(c.get("reconcile_variance_cents_max", 999)) <= 1),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def check_us_nexus(state: str, gross_usd: int, tx_count: int = 0) -> dict[str, Any]:
    st = state.strip().upper()
    rev_t, tx_t = US_THRESHOLDS.get(st, (100000, None))
    if rev_t == 0:
        return {"state": st, "status": "NO_STATE_SALES_TAX", "nexus": False}
    if st == "NY":
        hit = gross_usd >= rev_t and tx_count >= (tx_t or 100)
    else:
        hit = gross_usd >= rev_t or (tx_t is not None and tx_count >= tx_t)
    return {"state": st, "status": "NEXUS_TRIGGERED" if hit else "SAFE", "nexus": hit}


def calc_eu_vat_cents(country: str, net_cents: int, buyer_vat_id: str = "") -> dict[str, Any]:
    cc = country.strip().upper()
    cleaned = buyer_vat_id.strip().upper().replace(" ", "")
    if cleaned and cleaned.startswith(cc) and bool(EU_VAT_RE.match(cleaned)):
        return {"country": cc, "treatment": "B2B_REVERSE_CHARGE", "rate_pct": 0.0, "vat_cents": 0, "gross_cents": net_cents}
    rate = EU_RATES.get(cc, 0.0)
    vat = int(round(net_cents * rate / 100.0))
    return {"country": cc, "treatment": "B2C_OSS", "rate_pct": rate, "vat_cents": vat, "gross_cents": net_cents + vat}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LS-222 MIT Mini: US Sales Tax Nexus & EU VAT OSS Validator")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--check-nexus", nargs=3, metavar=("STATE", "GROSS_USD", "TX_COUNT"))
    ap.add_argument("--calc-vat", nargs=2, metavar=("EU_CC", "NET_CENTS"))
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.check_nexus:
        st, g, t = args.check_nexus
        print(json.dumps(check_us_nexus(st, int(g), int(t)), indent=2))
        return 0
    if args.calc_vat:
        cc, net = args.calc_vat
        print(json.dumps(calc_eu_vat_cents(cc, int(net)), indent=2))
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
