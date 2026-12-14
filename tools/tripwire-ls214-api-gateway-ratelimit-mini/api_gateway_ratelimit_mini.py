#!/usr/bin/env python3
"""API Gateway TokenBucket, Adaptive RateLimit & Tenant Quota Mini (MIT · 8 Core Rules · LS-214 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "RLM001", "severity": "CRITICAL", "title": "Non-atomic GET/SET rate counter instead of atomic Redis Lua EVALSHA"},
    {"rule_id": "RLM002", "severity": "CRITICAL", "title": "Untrusted X-Forwarded-For leftmost IP used for rate-limit key"},
    {"rule_id": "RLM003", "severity": "CRITICAL", "title": "Auth/OTP endpoints lack strict brute-force rate cap (<= 10 req/min)"},
    {"rule_id": "RLM004", "severity": "CRITICAL", "title": "Global shared rate-limit bucket lacks per-tenant isolation"},
    {"rule_id": "RLM005", "severity": "HIGH", "title": "Burst capacity exceeds 5x steady refill rate"},
    {"rule_id": "RLM006", "severity": "HIGH", "title": "AIMD adaptive P99 latency shedding disabled"},
    {"rule_id": "RLM007", "severity": "HIGH", "title": "429 responses missing Retry-After / RateLimit-* headers"},
    {"rule_id": "RLM008", "severity": "HIGH", "title": "Redis failover circuit-breaker or local fallback limiter unconfigured"},
]


def audit_gateway_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not bool(cfg.get("atomic_lua_evalsha", False)):
        out.append(RULES[0])
    if not bool(cfg.get("trusted_proxy_hops_enforced", False)):
        out.append(RULES[1])
    if int(cfg.get("auth_route_rpm", 999)) > 10:
        out.append(RULES[2])
    if not bool(cfg.get("per_tenant_isolation", False)):
        out.append(RULES[3])
    refill = float(cfg.get("refill_per_sec", 10))
    burst = float(cfg.get("burst_capacity", 1000))
    if refill <= 0 or burst > refill * 5:
        out.append(RULES[4])
    if not bool(cfg.get("aimd_enabled", False)):
        out.append(RULES[5])
    if not bool(cfg.get("standard_headers", False)):
        out.append(RULES[6])
    if not bool(cfg.get("failover_circuit_breaker", False)):
        out.append(RULES[7])
    return out


def allow_token_bucket(tokens: float, burst: float, refill: float, elapsed: float, cost: float, p99_ms: float = 80.0) -> bool:
    if refill <= 0 or burst <= 0 or cost <= 0:
        return False
    eff = refill * (0.5 if p99_ms > 250.0 else 1.0)
    avail = min(burst, max(0.0, tokens) + max(0.0, elapsed) * eff)
    return avail >= cost


def is_burst_ratio_safe(refill_per_sec: float, burst_capacity: float) -> bool:
    return refill_per_sec > 0 and 1.0 <= (burst_capacity / refill_per_sec) <= 5.0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="API Gateway TokenBucket & Adaptive RateLimit Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--sim-bucket", nargs=4, metavar=("TOKENS", "BURST", "REFILL", "COST"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.sim_bucket:
        t, b, rf, c = (float(x) for x in args.sim_bucket)
        ok = allow_token_bucket(t, b, rf, 0.0, c)
        print(json.dumps({"allowed": ok, "tokens": t, "cost": c}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_gateway_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
