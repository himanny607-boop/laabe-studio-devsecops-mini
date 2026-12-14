#!/usr/bin/env python3
"""AgentSandbox Mini (LS-272 Companion) — Open-Source MIT Companion to LS-272 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "FIRECRACKER_MICROVM_ISOLATE": [
        "KVM-MicroVM-Per-Session",
        0.58,
        192000,
        58.0
    ],
    "GVISOR_USER_KERNEL_SANDBOX": [
        "Runsc-Syscall-Intercept",
        0.56,
        180000,
        56.0
    ],
    "EGRESS_PROXY_DNS_PINNING": [
        "Zero-RFC1918-SSRF-Proxy",
        0.57,
        186000,
        57.0
    ],
    "IMDS_V2_METADATA_BLACKHOLE": [
        "169.254.169.254-Blocked",
        0.56,
        178000,
        56.0
    ],
    "TOOL_CALL_OPA_POLICY_GATE": [
        "Signed-Schema-Allowlist",
        0.55,
        174000,
        55.0
    ],
    "ENTERPRISE_ZERO_TRUST_AGENT": [
        "NIST-OWASP-Agentic-Guard",
        0.6,
        212000,
        60.0
    ]
}
RULES = [
    ('AGSBM001', 'CRITICAL', 'MicroVM / gVisor Sandbox', 'Run agent code/shell tools inside Firecracker MicroVM, gVisor, or WASM', lambda c: bool(c.get('microvm_sandbox_enforced'))),
    ('AGSBM002', 'CRITICAL', 'RFC1918 & Loopback Block', 'Block outbound calls to 10/8, 172.16/12, 192.168/16, 127/8, ::1', lambda c: bool(c.get('rfc1918_ssrf_blocked'))),
    ('AGSBM003', 'CRITICAL', 'Cloud IMDS Blackhole', 'Deny egress to 169.254.169.254 and metadata.google.internal', lambda c: bool(c.get('cloud_imds_blocked'))),
    ('AGSBM004', 'CRITICAL', 'DNS Rebinding Pinning', 'Pin resolved DNS IP at egress proxy to defeat TOCTOU DNS rebinding', lambda c: bool(c.get('dns_rebinding_pinned'))),
    ('AGSBM005', 'CRITICAL', 'Tool-Call Allowlist Gate', 'Validate every tool call against strict schema & capability allowlist', lambda c: bool(c.get('tool_allowlist_enforced'))),
    ('AGSBM006', 'CRITICAL', 'Zero Host Docker Socket', 'Forbid mounting /var/run/docker.sock or privileged CAP_SYS_ADMIN', lambda c: bool(c.get('docker_sock_forbidden'))),
    ('AGSBM007', 'CRITICAL', 'Proxy Secret Injection', 'Keep raw API/DB keys out of sandbox env; inject via egress proxy', lambda c: bool(c.get('proxy_credential_injection'))),
    ('AGSBM008', 'CRITICAL', 'Human Approval High-Risk', 'Require HITL approval gate for destructive write/delete/exec tools', lambda c: bool(c.get('hitl_destructive_gate_on'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='AgentSandbox Mini (LS-272 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-sandbox', nargs=4, metavar=('PROFILE', 'MONTHLY_TOOL_CALLS', 'BLOCKED_EGRESS_PCT', 'SANDBOX_ISOLATION_SCORE'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_sandbox')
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
