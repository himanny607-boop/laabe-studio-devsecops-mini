#!/usr/bin/env python3
"""ApiRatelimitBotShield Mini (LS-292 Companion) — Open-Source MIT Companion to LS-292 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "EDGE_TOKEN_BUCKET_REDIS_WAF": [
        "Cloudflare-Redis-SlidingWindow",
        0.64,
        260000,
        64.0
    ],
    "AI_CRAWLER_ROBOTS_WAF_BLOCK": [
        "GPTBot-ClaudeBot-Edge-403",
        0.63,
        250000,
        63.0
    ],
    "GRAPHQL_COST_DEPTH_LIMITER": [
        "AST-Depth6-Complexity1000-Cap",
        0.62,
        244000,
        62.0
    ],
    "LLM_INFERENCE_TPM_TENANT_CAP": [
        "PerTenant-TokenBucket-429",
        0.65,
        278000,
        65.0
    ],
    "HEADLESS_TLS_JA4_CHALLENGE": [
        "JA4-Fingerprint-Turnstile-Gate",
        0.61,
        238000,
        61.0
    ],
    "PAGINATION_LIMIT_100_CEILING": [
        "Block-Offset10k-DeepCursor",
        0.6,
        226000,
        60.0
    ]
}
RULES = [
    ('ABOTM001', 'CRITICAL', 'Distributed Edge Rate Limit', 'Enforce atomic sliding-window/token-bucket rate limits at edge + gateway before origin compute', lambda c: bool(c.get('edge_rate_limit_enabled'))),
    ('ABOTM002', 'CRITICAL', 'AI Crawler Policy Enforcement', 'Enforce signed `robots.txt` + WAF User-Agent/IP/ASN blocking for unauthorized AI training scrapers', lambda c: bool(c.get('ai_crawler_waf_blocked'))),
    ('ABOTM003', 'CRITICAL', 'Cost-Weighted Endpoint Quotas', 'Assign higher token costs (5x-25x) to LLM inference, PDF export, search, and heavy SQL endpoints', lambda c: bool(c.get('cost_weighted_quotas_on'))),
    ('ABOTM004', 'CRITICAL', 'Pagination Max Limit <= 100', 'Cap `limit`/`page_size` <= 100 and enforce keyset cursor pagination instead of deep `OFFSET`', lambda c: 0 < float(c.get('max_page_size_limit', 999999)) <= 100.0),
    ('ABOTM005', 'CRITICAL', 'GraphQL Depth <= 6 & Cost Cap', 'Enforce GraphQL AST max query depth <= 6, alias cap, and introspection disabled in prod', lambda c: 0 < float(c.get('max_graphql_depth', 999999)) <= 6.0),
    ('ABOTM006', 'CRITICAL', 'Auth & OTP Velocity Lockout', 'Rate-limit `/login`, `/signup`, `/otp`, and `/reset-password` to <= 10 req/min per IP/identifier', lambda c: 0 < float(c.get('max_auth_rpm', 999999)) <= 10.0),
    ('ABOTM007', 'CRITICAL', 'Request Body <= 1024 KB Guard', 'Reject oversized HTTP bodies (> 1024 KB) and deeply nested JSON (> 16 levels) at reverse proxy', lambda c: 0 < float(c.get('max_request_kb', 999999)) <= 1024.0),
    ('ABOTM008', 'CRITICAL', 'TLS / JA4 Headless Bot Gate', 'Challenge anomalous TLS/JA4 fingerprints and missing browser behavioral signals on public routes', lambda c: bool(c.get('ja4_bot_challenge_on'))),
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
    p = argparse.ArgumentParser(description='ApiRatelimitBotShield Mini (LS-292 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-api-shield', nargs=4, metavar=('PROFILE', 'DAILY_REQUESTS_M', 'BOT_TRAFFIC_PCT', 'COST_PER_M_REQ_USD'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_api_shield')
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
