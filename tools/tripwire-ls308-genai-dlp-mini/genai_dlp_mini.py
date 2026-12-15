#!/usr/bin/env python3
"""GenaiDlp Mini (LS-308 Companion) — Open-Source MIT Companion to LS-308 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "INLINE_AI_GATEWAY_DLP_PROXY": [
        "PreEgress-Deterministic-Redact-18ms",
        0.72,
        348000,
        72.0
    ],
    "SOURCE_CODE_SECRET_ENTROPY_GUARD": [
        "Block-PEM-AWS-JWT-APIKeys-PrePrompt",
        0.74,
        376000,
        74.0
    ],
    "PII_SSN_PAN_IBAN_TOKENIZATION": [
        "Luhn-Regex-NER-Reversible-Vault",
        0.71,
        338000,
        71.0
    ],
    "HIPAA_PHI_18_ID_SCRUBBER": [
        "SafeHarbor-Date-MRN-Patient-Mask",
        0.7,
        324000,
        70.0
    ],
    "SHADOW_AI_CASB_DNS_BLOCK": [
        "Force-Managed-SSO-Block-Public-Chat",
        0.69,
        308000,
        69.0
    ],
    "ZERO_DATA_RETENTION_ZDR_ROUTING": [
        "Enforce-ZeroTrain-Enterprise-Header",
        0.73,
        362000,
        73.0
    ]
}
RULES = [
    ('GDLPM001', 'CRITICAL', 'Inline AI DLP Proxy Enforced', 'Route 100% enterprise LLM traffic through a central DLP inspection & redaction proxy before egress', lambda c: bool(c.get('inline_dlp_proxy_active'))),
    ('GDLPM002', 'CRITICAL', 'Source-Code Secret & Key Scrubbing', 'Block or redact PEM private keys, AWS/GCP tokens, Stripe keys, JWTs, and high-entropy secrets in prompts', lambda c: bool(c.get('source_secret_scrub_on'))),
    ('GDLPM003', 'CRITICAL', 'PII Redaction (SSN / PAN / IBAN / Email)', 'Detect & mask SSNs, Luhn-valid payment cards, IBANs, phone numbers, and personal emails pre-egress', lambda c: bool(c.get('pii_redaction_active'))),
    ('GDLPM004', 'CRITICAL', 'Zero-Data-Retention (ZDR) API Enforced', 'Enforce contractual zero-training & zero-retention enterprise endpoints across all approved LLM providers', lambda c: bool(c.get('zdr_contract_enforced'))),
    ('GDLPM005', 'CRITICAL', 'Shadow-AI Unmanaged Endpoint Block', 'Block unsanctioned consumer AI domains/extensions at DNS/SWG/CASB and steer staff to SSO AI portal', lambda c: bool(c.get('shadow_ai_blocked'))),
    ('GDLPM006', 'CRITICAL', 'RAG Vector-DB Tenant ACL Enforced', 'Inject mandatory `tenant_id` / RBAC ACL filters inside vector retrieval queries before prompt assembly', lambda c: bool(c.get('rag_tenant_acl_enforced'))),
    ('GDLPM007', 'CRITICAL', 'Response Secret-Echo & Leak Filter', 'Scan LLM output streams for accidentally leaked system prompts, internal URLs, or credentials before SSE', lambda c: bool(c.get('output_leak_filter_on'))),
    ('GDLPM008', 'CRITICAL', 'No Raw PII in DLP Audit Logs', 'Log SHA-256 prompt hashes, rule triggers, and actor IDs without persisting raw unredacted PII/secrets', lambda c: bool(c.get('zero_raw_pii_in_logs'))),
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
    p = argparse.ArgumentParser(description='GenaiDlp Mini (LS-308 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-dlp-exposure', nargs=4, metavar=('PROFILE', 'MONTHLY_PROMPTS_K', 'SENSITIVE_LEAK_PCT', 'COMPLIANCE_RISK_K'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_dlp_exposure')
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
