#!/usr/bin/env python3
"""LS-251 MIT Mini — 2027 Production LLM Hallucination, PII Redaction & Output Guardrail Proxy Engine."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "FINTECH_SUPPORT_AGENT": [
        "Fintech-Support-LLM",
        0.44
    ],
    "HEALTHCARE_CLINICAL_RAG": [
        "Health-HIPAA-RAG",
        0.5
    ],
    "LEGAL_CONTRACT_COPILOT": [
        "Legal-Review-LLM",
        0.48
    ],
    "SAAS_SQL_ANALYST_BOT": [
        "Text2SQL-Guard",
        0.42
    ],
    "ECOMMERCE_SHOPPING_ASSIST": [
        "ECom-Concierge",
        0.34
    ],
    "CYBERSEC_SOC_TRIAGE_LLM": [
        "SOC-Triage-LLM",
        0.46
    ],
    "HR_RECRUITING_SCREENER": [
        "HR-Bias-Guard",
        0.4
    ],
    "INSURANCE_CLAIMS_ROUTER": [
        "Claims-PII-Proxy",
        0.45
    ],
    "B2B_SALES_SDR_AGENT": [
        "Sales-SDR-Outbound",
        0.36
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('LLMGM001', 'CRITICAL', 'SSN, credit card (Luhn), API keys & emails masked pre-inference', lambda c: bool(c.get('pre_llm_pii_redacted'))),
    Rule('LLMGM002', 'CRITICAL', 'RAG/context grounding score >= 0.85 enforced before response emit', lambda c: float(c.get('grounding_score_min', -1)) >= 0.85),
    Rule('LLMGM003', 'CRITICAL', 'Direct & indirect RAG prompt-injection classifier active', lambda c: bool(c.get('injection_guard_active'))),
    Rule('LLMGM004', 'CRITICAL', 'Structured JSON output validated against strict JSON Schema', lambda c: bool(c.get('json_schema_validated'))),
    Rule('LLMGM005', 'CRITICAL', 'System-prompt & internal tool-credential leakage blocked on egress', lambda c: bool(c.get('system_prompt_canary_active'))),
    Rule('LLMGM006', 'CRITICAL', 'Enterprise LLM endpoints enforce zero-data-retention (ZDR) DPA', lambda c: bool(c.get('zero_data_retention_enforced'))),
    Rule('LLMGM007', 'CRITICAL', 'Unauthorized discount, SLA, or refund commitments blocked', lambda c: bool(c.get('unauthorized_commitment_blocked'))),
    Rule('LLMGM008', 'CRITICAL', 'Tool-call arguments validated against strict type & RBAC allowlist', lambda c: bool(c.get('tool_args_rbac_validated'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    key = profile.upper()
    stack, f1 = PROFILES.get(key, PROFILES['FINTECH_SUPPORT_AGENT'])
    a, b, c = max(1.0, float(v1)), max(0.1, float(v2)), max(0.1, float(v3))
    monthly = round((a * 0.04 * f1) + (b * 0.12) + (c * 30.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{key}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode()).hexdigest()
    return {"profile": key, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-251 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-guardrail", nargs=4, metavar=('PROFILE', 'DAILY_REQUESTS', 'AVG_TOKENS', 'HALLUCINATION_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_guardrail')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        fnd = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"status": "PASS" if not fnd else "FAIL", "findings": fnd}, indent=2))
        return 0 if not fnd else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
