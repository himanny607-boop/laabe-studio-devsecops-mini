#!/usr/bin/env python3
"""ZerotrustApiMtls Mini (LS-280 Companion) — Open-Source MIT Companion to LS-280 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "KONG_GATEWAY_MTLS_OAUTH2": [
        "Kong-DPoP-mTLS-CertPin",
        0.61,
        232000,
        61.0
    ],
    "ENVOY_ISTIO_SPIFFE_STRICT": [
        "Envoy-SDS-SPIRE-ShortTTL",
        0.62,
        240000,
        62.0
    ],
    "APIGEE_OAUTH_SCOPE_GUARD": [
        "Apigee-Mint-LeastPrivilege",
        0.59,
        218000,
        59.0
    ],
    "AWS_API_GW_CUSTOM_AUTH_MTLS": [
        "APIGW-TrustStore-ACM-Rotate",
        0.6,
        226000,
        60.0
    ],
    "CLOUDFLARE_ZERO_TRUST_MTLS": [
        "CF-Access-Origin-mTLS-Pin",
        0.6,
        222000,
        60.0
    ],
    "NGINX_PLUS_OIDC_PKCE_GATE": [
        "NGINX-JWKS-Introspect-Cache",
        0.58,
        208000,
        58.0
    ]
}
RULES = [
    ('ZTAM001', 'CRITICAL', 'Strict mTLS Edge & East-West', 'Enforce mutual TLS (client cert verified) on external B2B & internal microservice hops', lambda c: bool(c.get('strict_mtls_enforced'))),
    ('ZTAM002', 'CRITICAL', 'TLS 1.3 Minimum Cipher', 'Disable TLS 1.0/1.1 and weak RSA/CBC suites; mandate TLS 1.3 / ECDHE-AEAD', lambda c: bool(c.get('tls13_aead_only'))),
    ('ZTAM003', 'CRITICAL', 'Zero Wildcard OAuth2 Scopes', 'Reject wildcard scopes (*, admin:all, root) on issued JWT/OAuth2 access tokens', lambda c: bool(c.get('zero_wildcard_oauth_scopes'))),
    ('ZTAM004', 'CRITICAL', 'JWT Aud/Iss/Alg Strict Pin', 'Validate exact aud, iss, exp, and pin RS256/ES256/EdDSA (ban alg:none & HS256 swap)', lambda c: bool(c.get('jwt_aud_iss_alg_pinned'))),
    ('ZTAM005', 'CRITICAL', 'Auto mTLS Cert Rotation <= 30d', 'Rotate workload/gateway mTLS certificates automatically at <= 30 days with dual trust overlap', lambda c: 0 < float(c.get('mtls_cert_ttl_days', 999)) <= 30.0),
    ('ZTAM006', 'CRITICAL', 'OAuth2 Scope Drift Guard', 'Diff live gateway route scopes against signed OpenAPI/Git baseline and block drift', lambda c: bool(c.get('oauth_scope_drift_blocked'))),
    ('ZTAM007', 'CRITICAL', 'Sender-Constrained Tokens (DPoP/mTLS)', 'Bind high-privilege OAuth2 tokens to client key via RFC 9449 DPoP or RFC 8705 mTLS thumbprint', lambda c: bool(c.get('sender_constrained_tokens_on'))),
    ('ZTAM008', 'CRITICAL', 'Zero Static API Keys in Gateway', 'Ban long-lived static API keys on Tier-1 endpoints; require OIDC/SPIFFE/short-TTL tokens', lambda c: bool(c.get('zero_static_api_keys'))),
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
    p = argparse.ArgumentParser(description='ZerotrustApiMtls Mini (LS-280 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-gateway', nargs=4, metavar=('PROFILE', 'API_ENDPOINTS_COUNT', 'MTLS_CERTS_COUNT', 'SCOPE_COMPLIANCE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_gateway')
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
