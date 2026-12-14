#!/usr/bin/env python3
"""ServerlessFinOps Mini (LS-268 Companion) — Open-Source MIT Companion to LS-268 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "AWS_LAMBDA_ARM64_POWER_TUNE": [
        "Graviton3-ARM64-SweetSpot",
        0.55,
        162000,
        55.0
    ],
    "GCP_CLOUDRUN_REQ_BILLING": [
        "Request-Based-CPU-Throttled",
        0.53,
        148000,
        53.0
    ],
    "JAVA_SNAPSTART_JVM_WARM": [
        "Lambda-SnapStart-CRaC",
        0.56,
        170000,
        56.0
    ],
    "VPC_PRIVATELINK_ZERO_NAT": [
        "Gateway-Endpoint-No-NAT",
        0.54,
        154000,
        54.0
    ],
    "COLDSTART_P99_800MS_SLA": [
        "API-Gateway-P99-Lock",
        0.54,
        156000,
        54.0
    ],
    "SERVERLESS_FINOPS_WAR_ROOM": [
        "MultiCloud-Zero-Waste-Suite",
        0.59,
        192000,
        59.0
    ]
}
RULES = [
    ('SVLSM001', 'CRITICAL', 'ARM64 Graviton', 'Deploy eligible Lambda workloads on arm64 architecture for ~20% GB-s savings', lambda c: bool(c.get('arm64_graviton_enabled'))),
    ('SVLSM002', 'CRITICAL', 'Memory Power-Tuning', 'Right-size function memory to optimal cost/duration knee (>= 0.85 efficiency)', lambda c: float(c.get('memory_power_tuned_ratio', 0)) >= 0.85),
    ('SVLSM003', 'CRITICAL', 'Cold-Start Mitigation', 'Enable SnapStart, Startup CPU Boost, or scheduled min-instances on P99 APIs', lambda c: bool(c.get('cold_start_mitigation_enabled'))),
    ('SVLSM004', 'CRITICAL', 'Zero VPC NAT Tax', 'Eliminate idle VPC NAT Gateway costs using S3/DynamoDB Gateway Endpoints', lambda c: bool(c.get('vpc_nat_egress_eliminated'))),
    ('SVLSM005', 'CRITICAL', 'Concurrency Cap', 'Enforce reserved concurrency / max-instances cap to prevent runaway billing', lambda c: bool(c.get('max_concurrency_capped'))),
    ('SVLSM006', 'CRITICAL', 'Artifact Size Cap', 'Keep Lambda deployment zip <= 50 MB (or slim distroless Cloud Run image)', lambda c: 0 < int(c.get('artifact_size_mb_max', 999999)) <= 50),
    ('SVLSM007', 'CRITICAL', 'Sync Timeout Cap', 'Limit synchronous HTTP API function timeouts to <= 30 seconds', lambda c: 0 < int(c.get('sync_timeout_seconds_max', 999999)) <= 30),
    ('SVLSM008', 'CRITICAL', 'Recursive Loop Break', 'Enable recursive invocation loop detection between storage/queues and functions', lambda c: bool(c.get('recursive_loop_protection_on'))),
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
    p = argparse.ArgumentParser(description='ServerlessFinOps Mini (LS-268 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-serverless', nargs=4, metavar=('PROFILE', 'MONTHLY_INVOCATIONS_K', 'AVG_DURATION_MS', 'COLD_START_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_serverless')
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
