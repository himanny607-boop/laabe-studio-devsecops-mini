#!/usr/bin/env python3
"""PaymentRouting Mini (LS-270 Companion) — Open-Source MIT Companion to LS-270 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "US_DOMESTIC_STRIPE_ADYEN": [
        "Stripe-Primary-Adyen-Backup",
        0.56,
        178000,
        56.0
    ],
    "EU_PSD2_SCA_LOCAL_ACQUIRING": [
        "Adyen-EU-Local-SEPA",
        0.55,
        172000,
        55.0
    ],
    "CROSS_BORDER_FX_SHIELD": [
        "Multi-Currency-Local-Settled",
        0.57,
        184000,
        57.0
    ],
    "SOFT_DECLINE_SMART_RETRY": [
        "ISO8583-Code-Adaptive-Retry",
        0.55,
        168000,
        55.0
    ],
    "NETWORK_TOKEN_VAULT_SYNC": [
        "Visa-MC-Agnostic-Vault",
        0.56,
        174000,
        56.0
    ],
    "ENTERPRISE_270TH_GLOBAL_MESH": [
        "3-PSP-Active-Active-Mesh",
        0.6,
        210000,
        60.0
    ]
}
RULES = [
    ('PAYRM001', 'CRITICAL', 'Multi-PSP Active Backup', 'Configure >= 2 independent payment processors (Stripe/Adyen/PayPal) for failover', lambda c: bool(c.get('multi_psp_failover_armed'))),
    ('PAYRM002', 'CRITICAL', 'Network Token Vault', 'Use processor-agnostic network token vault to avoid vendor lock-in', lambda c: bool(c.get('network_token_vault_agnostic'))),
    ('PAYRM003', 'CRITICAL', 'Soft-Decline Failover', 'Reroute retryable soft declines cleanly to backup PSP once', lambda c: bool(c.get('soft_decline_reroute_enabled'))),
    ('PAYRM004', 'CRITICAL', 'Idempotency Key Guard', 'Enforce deterministic UUIDv4/SHA-256 idempotency key across PSPs', lambda c: bool(c.get('cross_psp_idempotency_enforced'))),
    ('PAYRM005', 'CRITICAL', 'Local Acquiring Region', 'Route EU/UK/APAC/US transactions to same-region local acquiring MIDs', lambda c: bool(c.get('local_region_acquiring_enabled'))),
    ('PAYRM006', 'CRITICAL', 'Webhook HMAC Verify', 'Verify cryptographic HMAC/Ed25519 signatures on all PSP webhooks', lambda c: bool(c.get('webhook_signature_verified'))),
    ('PAYRM007', 'CRITICAL', 'PCI DSS v4.0 SAQ-A', 'Isolate raw PANs outside app servers via hosted tokenization fields', lambda c: bool(c.get('pci_dss_saq_a_isolated'))),
    ('PAYRM008', 'CRITICAL', 'Least-Cost Debit Route', 'Route eligible US debit volume over lowest-cost PINless rails', lambda c: bool(c.get('us_debit_least_cost_routed'))),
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
    p = argparse.ArgumentParser(description='PaymentRouting Mini (LS-270 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-routing', nargs=4, metavar=('PROFILE', 'MONTHLY_TX_COUNT', 'FAILOVER_RECOVERY_PCT', 'CROSS_BORDER_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_routing')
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
