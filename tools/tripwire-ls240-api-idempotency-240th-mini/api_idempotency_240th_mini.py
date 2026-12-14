#!/usr/bin/env python3
"""LS-240 240th Edition MIT Mini — API Rate-Limit, Webhook Retry & Payment Idempotency Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[str, int]] = {
    "STRIPE_CHECKOUT_IDEMPOTENCY": ("Stripe", 120),
    "OPENAI_LLM_STREAM_GATEWAY": ("LLM-Proxy", 250),
    "CLOUDFLARE_EDGE_RATELIMIT": ("CF-Workers", 35),
    "AWS_API_GATEWAY_TOKEN_BUCKET": ("AWS-APIGW", 80),
    "SHOPIFY_WEBHOOK_HMAC_RETRY": ("Shopify", 150),
    "FINTECH_LEDGER_DOUBLE_CHARGE_GUARD": ("ACH/Stripe", 90),
    "SAAS_MULTI_TENANT_QUOTA": ("Kong/Redis", 60),
    "SUBSCRIPTION_RENEWAL_LOCK": ("Billing-Core", 100),
    "AI_TOOL_CALL_IDEMPOTENCY": ("MCP-Gateway", 95),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("APIGM001", "CRITICAL", "Mandatory Idempotency-Key header on mutating payment routes", lambda c: bool(c.get("idempotency_key_required"))),
    Rule("APIGM002", "CRITICAL", "Canonical payload SHA-256 mismatch rejected with 422", lambda c: bool(c.get("idempotency_payload_hash_verified"))),
    Rule("APIGM003", "CRITICAL", "Distributed atomic in-flight lock blocks concurrent double-charge", lambda c: bool(c.get("atomic_inflight_lock_enabled"))),
    Rule("APIGM004", "CRITICAL", "Webhook HMAC-SHA256 verified with constant-time compare", lambda c: bool(c.get("webhook_hmac_constant_time_verified"))),
    Rule("APIGM005", "CRITICAL", "Webhook replay timestamp window <= 300 seconds", lambda c: int(c.get("webhook_replay_window_sec_max", 9999)) <= 300),
    Rule("APIGM006", "HIGH", "Per-tenant token-bucket rate limiter enforced at edge", lambda c: bool(c.get("per_tenant_token_bucket_active"))),
    Rule("APIGM007", "HIGH", "Exponential backoff with full jitter & DLQ replay active", lambda c: bool(c.get("webhook_dlq_replay_enabled"))),
    Rule("APIGM008", "HIGH", "SHA-256 tamper seal generated on payment idempotency receipt", lambda c: bool(c.get("payment_receipt_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_resilience(profile: str, monthly_tx: float, dup_pct: float, ticket_usd: float) -> dict[str, Any]:
    gw, sla = PROFILES.get(profile.upper(), ("Stripe", 120))
    tx = max(100.0, float(monthly_tx))
    dup = min(20.0, max(0.05, float(dup_pct))) / 100.0
    sav = tx * dup * max(1.0, float(ticket_usd))
    sha = hashlib.sha256(f"{profile.upper()}:{tx:.0f}:{sav:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "gateway": gw,
        "burst_sla_ms": sla,
        "monthly_protected_usd": round(sav, 2),
        "annual_protected_usd": round(sav * 12.0, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-240 240th MIT Mini — API Rate-Limit & Idempotency Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-resilience", nargs=4, metavar=("PROFILE", "MONTHLY_TX", "DUP_PCT", "TICKET_USD"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.analyze_resilience:
        pr, tx, dp, tk = args.analyze_resilience
        print(json.dumps(analyze_resilience(pr, float(tx), float(dp), float(tk)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
