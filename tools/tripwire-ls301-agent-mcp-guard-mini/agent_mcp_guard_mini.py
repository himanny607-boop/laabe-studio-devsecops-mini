#!/usr/bin/env python3
"""AgentMcpGuard Mini (LS-301 Companion) — Open-Source MIT Companion to LS-301 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "MCP_SERVER_ALLOWLIST_SANDBOX": [
        "Signed-MCP-Manifest-SHA256-Pin",
        0.66,
        286000,
        66.0
    ],
    "DESTRUCTIVE_TOOL_HITL_GATE": [
        "Block-Delete-Wire-SQLDrop-HITL",
        0.68,
        315000,
        68.0
    ],
    "INDIRECT_RAG_INJECTION_SHIELD": [
        "Strip-HiddenHTML-ZeroWidth-Docs",
        0.65,
        278000,
        65.0
    ],
    "CODING_AGENT_SHELL_SANDBOX": [
        "Seccomp-NoNet-ReadOnlyRoot-Exec",
        0.67,
        298000,
        67.0
    ],
    "OAUTH_SHORT_LIVED_DELEGATED": [
        "PerUser-OBO-Token-15m-NoGodKey",
        0.64,
        270000,
        64.0
    ],
    "TOOL_POISONING_SCHEMA_DIFF": [
        "Pin-MCP-Tool-Desc-Signature-Hash",
        0.65,
        282000,
        65.0
    ]
}
RULES = [
    ('AMCPM001', 'CRITICAL', 'Signed MCP Manifest & Tool Pinning', 'Pin SHA-256 of MCP server binaries, tool schemas, and descriptions to block rug-pull tool poisoning', lambda c: bool(c.get('mcp_tool_manifest_pinned'))),
    ('AMCPM002', 'CRITICAL', 'HITL Approval for Destructive Tools', 'Require explicit human-in-the-loop confirmation for delete, wire transfer, IAM grant, or prod deploy tools', lambda c: bool(c.get('destructive_tool_hitl_enforced'))),
    ('AMCPM003', 'CRITICAL', 'Indirect Prompt-Injection Isolation', 'Delimit untrusted RAG docs, emails, and web pages with strict data-vs-instruction boundaries & classifier', lambda c: bool(c.get('indirect_injection_isolated'))),
    ('AMCPM004', 'CRITICAL', 'No Shared God-Token; Per-User OBO', 'Enforce OAuth On-Behalf-Of user-scoped short-lived tokens (<= 15m) instead of static admin API keys', lambda c: 0 <= float(c.get('max_delegated_token_minutes', 999999)) <= 15.0),
    ('AMCPM005', 'CRITICAL', 'Block Markdown/URL Exfiltration', 'Block unapproved external domains, dynamic Markdown image beacons, and webhook egress from LLM outputs', lambda c: bool(c.get('exfil_egress_blocked'))),
    ('AMCPM006', 'CRITICAL', 'Containerized Shell & FS Sandbox', 'Run code-execution and stdio MCP tools in ephemeral rootless containers with read-only mounts & no host net', lambda c: bool(c.get('agent_sandbox_isolated'))),
    ('AMCPM007', 'CRITICAL', 'Real-Time Secret & PII Redaction', 'Scrub API keys, JWTs, private keys, and PII from tool responses before re-entering LLM context', lambda c: bool(c.get('tool_output_secret_redacted'))),
    ('AMCPM008', 'CRITICAL', 'Strict Allowlisted MCP Registry', 'Allow only enterprise-approved, security-reviewed MCP servers; block ad-hoc `npx`/`uvx` unvetted tools', lambda c: bool(c.get('mcp_registry_allowlist_only'))),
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
    p = argparse.ArgumentParser(description='AgentMcpGuard Mini (LS-301 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-agent-risk', nargs=4, metavar=('PROFILE', 'DAILY_AGENT_RUNS', 'MCP_TOOLS_EXPOSED', 'AVG_INCIDENT_COST_USD'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_agent_risk')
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
