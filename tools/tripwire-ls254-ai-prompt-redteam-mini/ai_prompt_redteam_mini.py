#!/usr/bin/env python3
"""LS-254 MIT Mini — AI Prompt Supply-Chain, Jailbreak & Data-Exfiltration Red-Team Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "ENTERPRISE_COPILOT_RAG": [
        "Enterprise-RAG-Bot",
        0.48,
        120000,
        48.0
    ],
    "AGENTIC_MCP_TOOL_RUNNER": [
        "MCP-Agent-Sandbox",
        0.52,
        140000,
        52.0
    ],
    "CUSTOMER_SUPPORT_CHATBOT": [
        "Support-Chat-LLM",
        0.4,
        82000,
        40.0
    ],
    "INTERNAL_CODE_ASSISTANT": [
        "IDE-Code-Copilot",
        0.46,
        105000,
        46.0
    ],
    "FINTECH_UNDERWRITING_AI": [
        "Fintech-Credit-AI",
        0.5,
        130000,
        50.0
    ],
    "MULTI_AGENT_ORCHESTRATOR": [
        "Swarm-Coordinator",
        0.53,
        145000,
        53.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('AIPRM001', 'CRITICAL', 'Isolate system instructions from untrusted user/RAG tokens', lambda c: bool(c.get('system_prompt_xml_isolated'))),
    Rule('AIPRM002', 'CRITICAL', 'Block markdown/HTML external image exfiltration beacons', lambda c: bool(c.get('markdown_external_image_blocked'))),
    Rule('AIPRM003', 'CRITICAL', 'Pin MCP tool descriptions & schemas via SHA-256', lambda c: bool(c.get('mcp_tool_schema_sha256_pinned'))),
    Rule('AIPRM004', 'CRITICAL', 'Scan retrieved RAG chunks for indirect prompt injections', lambda c: bool(c.get('indirect_rag_injection_scanned'))),
    Rule('AIPRM005', 'CRITICAL', 'Require safetensors and ban Python pickle model deserialization', lambda c: bool(c.get('safetensors_only_pickle_banned'))),
    Rule('AIPRM006', 'CRITICAL', 'Filter vector DB queries by verified tenant_id and RBAC ACLs', lambda c: bool(c.get('rag_vector_tenant_acl_enforced'))),
    Rule('AIPRM007', 'CRITICAL', 'Block outbound LLM replies leaking AWS/OpenAI/Stripe/JWT secrets', lambda c: bool(c.get('outbound_secret_token_dlp_active'))),
    Rule('AIPRM008', 'CRITICAL', 'Require HITL approval before destructive SQL/shell/email calls', lambda c: bool(c.get('destructive_tool_hitl_required'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    key = profile.strip().upper()
    if key not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[key]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.04 * f1) + (b * 18.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{key}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": key, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-254 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-redteam", nargs=4, metavar=('PROFILE', 'DAILY_PROMPTS_K', 'RAG_CORPUS_DOCS_K', 'EXFIL_RISK_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_redteam")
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
