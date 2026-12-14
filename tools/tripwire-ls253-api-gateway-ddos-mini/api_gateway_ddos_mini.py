#!/usr/bin/env python3
"""LS-253 MIT Mini — API Gateway, GraphQL & Rate-Limit DDoS Cost Protection Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, list[Any]] = {
    "PUBLIC_GRAPHQL_SAAS_API": [
        "GraphQL-Apollo-Edge",
        0.45,
        95000,
        45.0
    ],
    "MULTI_TENANT_B2B_REST": [
        "REST-Kong-Gateway",
        0.42,
        85000,
        42.0
    ],
    "AI_INFERENCE_GATEWAY": [
        "LLM-Token-Gateway",
        0.5,
        125000,
        50.0
    ],
    "FINTECH_OPEN_BANKING_API": [
        "PSD2-FAPI-Gateway",
        0.48,
        115000,
        48.0
    ],
    "HIGH_TRAFFIC_ECOM_API": [
        "ECom-Storefront-API",
        0.46,
        108000,
        46.0
    ],
    "SERVERLESS_LAMBDA_APIGW": [
        "AWS-APIGW-Lambda",
        0.52,
        135000,
        52.0
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('APIGM001', 'CRITICAL', 'Enforce static GraphQL query depth ceiling <= 8 levels', lambda c: 0 <= float(c.get('graphql_max_depth_limit', 999999)) <= 8.0),
    Rule('APIGM002', 'CRITICAL', 'Reject GraphQL queries exceeding complexity budget <= 1000', lambda c: 0 <= float(c.get('graphql_complexity_budget_max', 999999)) <= 1000.0),
    Rule('APIGM003', 'CRITICAL', 'Disable GraphQL __schema and __type introspection in production', lambda c: bool(c.get('graphql_introspection_disabled_prod'))),
    Rule('APIGM004', 'CRITICAL', 'Cap GraphQL batched operations per HTTP request <= 10', lambda c: 0 <= float(c.get('graphql_batch_array_max', 999999)) <= 10.0),
    Rule('APIGM005', 'CRITICAL', 'Enforce distributed Redis/Edge token-bucket rate limits', lambda c: bool(c.get('distributed_token_bucket_enabled'))),
    Rule('APIGM006', 'CRITICAL', 'Reject JWT alg=none and pin RS256/EdDSA via JWKS', lambda c: bool(c.get('jwt_alg_none_rejected'))),
    Rule('APIGM007', 'CRITICAL', 'Block SSRF calls to 169.254.169.254 and RFC1918 ranges', lambda c: bool(c.get('ssrf_metadata_cidr_blocked'))),
    Rule('APIGM008', 'CRITICAL', 'Set reserved concurrency & hard billing circuit-breaker', lambda c: bool(c.get('serverless_concurrency_ceiling_set'))),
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
    p = argparse.ArgumentParser(description="LS-253 MIT Mini")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-gateway", nargs=4, metavar=('PROFILE', 'DAILY_REQUESTS_K', 'BOT_TRAFFIC_PCT', 'GRAPHQL_MAX_DEPTH'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    val = getattr(args, "analyze_gateway")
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
