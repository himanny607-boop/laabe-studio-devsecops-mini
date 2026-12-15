#!/usr/bin/env python3
"""SaasTaxNexus Mini (LS-302 Companion) — Open-Source MIT Companion to LS-302 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "US_45_STATE_ECONOMIC_NEXUS": [
        "$100k-Trailing-12M-SaaS-Nexus",
        0.64,
        240000,
        64.0
    ],
    "NY_TX_WA_MA_SAAS_TAXABILITY": [
        "B2B-B2C-Cloud-Software-Rates",
        0.66,
        265000,
        66.0
    ],
    "EU_VAT_OSS_B2C_GEO_EVIDENCE": [
        "2-NonConflicting-Location-Proof",
        0.63,
        228000,
        63.0
    ],
    "EU_B2B_VIES_REVERSE_CHARGE": [
        "RealTime-VIES-VAT-ID-Validation",
        0.65,
        252000,
        65.0
    ],
    "UK_AU_CA_NONRESIDENT_GST_VAT": [
        "UK-20Pct-AU-10Pct-CA-GST-PST",
        0.62,
        220000,
        62.0
    ],
    "B2B_EXEMPTION_CERT_VAULT_SYNC": [
        "Resale-Gov-501c3-Cert-Expiry",
        0.64,
        244000,
        64.0
    ]
}
RULES = [
    ('STAXM001', 'CRITICAL', 'Rolling 12M Economic Nexus Monitor', 'Track trailing 12-month & calendar-year gross/taxable revenue per US state against $100k thresholds daily', lambda c: bool(c.get('rolling_nexus_monitor_on'))),
    ('STAXM002', 'CRITICAL', '80% Pre-Threshold Registration Alert', 'Alert finance automatically when any state reaches >= 80% of economic nexus dollar or txn threshold', lambda c: 0 <= float(c.get('nexus_alert_threshold_pct', 999999)) <= 80.0),
    ('STAXM003', 'CRITICAL', 'Verified 5-Digit/ZIP+4 Rooftop Rates', 'Calculate state, county, city, and special district tax using full street/ZIP+4 rather than 5-digit ZIP', lambda c: bool(c.get('rooftop_tax_rate_verified'))),
    ('STAXM004', 'CRITICAL', 'SaaS Product Taxability Code Mapping', 'Assign deterministic tax codes distinguishing B2B SaaS, downloadable software, API usage, and support', lambda c: bool(c.get('saas_tax_codes_mapped'))),
    ('STAXM005', 'CRITICAL', 'EU VAT OSS & Non-Resident Digital', 'Collect & remit EU OSS / UK VAT on B2C digital/SaaS sales from Euro 1 with automated geo-evidence', lambda c: bool(c.get('eu_vat_oss_compliant'))),
    ('STAXM006', 'CRITICAL', 'Real-Time EU VIES & UK VAT Validation', 'Validate customer VAT IDs via official VIES/HMRC APIs before applying B2B reverse-charge 0% treatment', lambda c: bool(c.get('b2b_vat_id_validated'))),
    ('STAXM007', 'CRITICAL', 'B2B Exemption Certificate Vault', 'Collect, validate, and track expiration of state resale, non-profit, and government exemption certs', lambda c: bool(c.get('exemption_cert_vault_active'))),
    ('STAXM008', 'CRITICAL', '2 Non-Conflicting EU Location Proofs', 'Store billing address, IP country, and BIN country (at least 2 matching proofs) for 10 years per EU VAT law', lambda c: bool(c.get('two_location_proofs_stored'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(0.01, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='SaasTaxNexus Mini (LS-302 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-tax-exposure', nargs=4, metavar=('PROFILE', 'ANNUAL_GLOBAL_ARR_USD', 'ACTIVE_TAX_STATES', 'UNCOLLECTED_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_tax_exposure')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
