#!/usr/bin/env python3
"""SecurityRfp Mini (LS-311 Companion) — Open-Source MIT Companion to LS-311 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "TRUST_CENTER_SELF_SERVE_NDA": [
        "1Click-Clickwrap-NDA-SOC2-PenTest-Pack",
        0.75,
        420000,
        75.0
    ],
    "CAIQ_V4_CANONICAL_ANSWER_BANK": [
        "PreAnswered-310-Controls-Evidence-Map",
        0.73,
        378000,
        73.0
    ],
    "SIG_LITE_CORE_VENDOR_PACKET": [
        "Standardized-SIG-Banking-Enterprise-Ready",
        0.72,
        362000,
        72.0
    ],
    "HECVAT_HIGHER_ED_GOV_VAULT": [
        "US-University-State-Procurement-FastTrack",
        0.69,
        314000,
        69.0
    ],
    "ZERO_HALLUCINATION_RAG_RFP_BOT": [
        "Strict-Approved-Snippet-Citation-Only",
        0.74,
        396000,
        74.0
    ],
    "SOC2_TYPE2_PENTEST_BRIDGE_PACK": [
        "Current-Attestation-BridgeLetter-Fresh",
        0.71,
        344000,
        71.0
    ]
}
RULES = [
    ('SRFPM001', 'CRITICAL', 'Public Trust Center + Clickwrap NDA', 'Host a live Trust Center with instant clickwrap NDA gating SOC 2, ISO 27001, and pentest reports', lambda c: bool(c.get('trust_center_clickwrap_nda'))),
    ('SRFPM002', 'CRITICAL', 'CAIQ v4 & SIG Lite Master Vault', 'Maintain pre-approved canonical answers for CSA CAIQ v4 and Shared Assessments SIG Lite', lambda c: bool(c.get('caiq_sig_vault_maintained'))),
    ('SRFPM003', 'CRITICAL', 'SOC 2 Type II / ISO <= 12 Months', 'Keep active SOC 2 Type II or ISO 27001 report + signed bridge letter within <= 12 months freshness', lambda c: bool(c.get('soc2_report_fresh_12m'))),
    ('SRFPM004', 'CRITICAL', 'Annual 3rd-Party Pentest <= 12m', 'Publish redacted executive summary of third-party CREST/OSCP penetration test conducted <= 12 months ago', lambda c: bool(c.get('pentest_exec_summary_12m'))),
    ('SRFPM005', 'CRITICAL', 'Zero-Hallucination Citation Check', 'Require every AI-assisted RFP response to cite an approved canonical Vault ID; never fabricate controls', lambda c: bool(c.get('zero_hallucination_citation_on'))),
    ('SRFPM006', 'CRITICAL', 'Pre-Signed GDPR / UK / US DPA', 'Provide pre-signed Data Processing Addendum (EU SCCs, UK IDTA, CCPA/CPRA service-provider terms)', lambda c: bool(c.get('presigned_dpa_sccs_ready'))),
    ('SRFPM007', 'CRITICAL', 'GenAI / LLM ZDR & No-Train Rider', 'Include explicit AI Data Governance Addendum confirming Zero-Data-Retention & zero customer-data training', lambda c: bool(c.get('ai_zdr_addendum_ready'))),
    ('SRFPM008', 'CRITICAL', 'Security Review SLA <= 48 Hours', 'Enforce <= 48h turnaround SLA on incoming buyer security questionnaires via dedicated SE/SecOps triage', lambda c: 0 <= float(c.get('max_questionnaire_sla_hours', 999999)) <= 48.0),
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
    p = argparse.ArgumentParser(description='SecurityRfp Mini (LS-311 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-rfp-velocity', nargs=4, metavar=('PROFILE', 'ANNUAL_DEAL_PIPELINE_K', 'QUESTIONNAIRE_DELAY_DAYS', 'AVG_ACV_K'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_rfp_velocity')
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
