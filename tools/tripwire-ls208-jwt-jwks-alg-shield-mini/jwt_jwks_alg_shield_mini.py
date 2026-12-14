#!/usr/bin/env python3
"""JWT & JWKS KeyRotation & AlgorithmConfusion Mini (MIT · 8 Core Rules · LS-208 Companion)."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "JWKM001", "severity": "CRITICAL", "title": "JWT verifier accepts alg='none' or unsigned tokens"},
    {"rule_id": "JWKM002", "severity": "CRITICAL", "title": "Symmetric HS* and asymmetric RS*/ES* mixed in one verifier"},
    {"rule_id": "JWKM003", "severity": "CRITICAL", "title": "Untrusted jku/x5u remote header fetch or embedded jwk allowed"},
    {"rule_id": "JWKM004", "severity": "CRITICAL", "title": "kid header lacks strict alphanumeric regex validation"},
    {"rule_id": "JWKM005", "severity": "CRITICAL", "title": "iss or aud claim verification disabled"},
    {"rule_id": "JWKM006", "severity": "HIGH", "title": "Access token TTL exceeds 900s or clock skew leeway > 60s"},
    {"rule_id": "JWKM007", "severity": "HIGH", "title": "Zero-downtime dual-key JWKS rotation overlap missing"},
    {"rule_id": "JWKM008", "severity": "HIGH", "title": "JWKS fetched over plaintext HTTP or private JWK fields exposed"},
]

KID_RE = re.compile(r"^[A-Za-z0-9._-]{4,64}$")
ASYM_ALLOW = {"RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA"}


def audit_jwt_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    algs = [str(a) for a in cfg.get("allowed_algs", [])]
    if "none" in [a.lower() for a in algs] or bool(cfg.get("allow_unsigned", False)):
        out.append(RULES[0])
    if any(a.startswith("HS") for a in algs) and any(a in ASYM_ALLOW for a in algs):
        out.append(RULES[1])
    if bool(cfg.get("allow_jku_x5u_fetch", False)) or bool(cfg.get("accept_embedded_jwk", False)):
        out.append(RULES[2])
    if not bool(cfg.get("kid_regex_validated", False)):
        out.append(RULES[3])
    if not (bool(cfg.get("verify_iss", False)) and bool(cfg.get("verify_aud", False))):
        out.append(RULES[4])
    if int(cfg.get("access_token_ttl_sec", 99999)) > 900 or int(cfg.get("clock_skew_leeway_sec", 999)) > 60:
        out.append(RULES[5])
    if not bool(cfg.get("dual_key_overlap_enabled", False)):
        out.append(RULES[6])
    if not str(cfg.get("jwks_uri", "")).startswith("https://") or bool(cfg.get("private_jwk_fields_exposed", False)):
        out.append(RULES[7])
    return out


def is_alg_safe(alg: str, allowlist: list[str]) -> bool:
    if not alg or alg.lower() == "none":
        return False
    if any(a.startswith("HS") for a in allowlist) and any(a in ASYM_ALLOW for a in allowlist):
        return False
    return alg in set(allowlist)


def is_valid_kid(kid: str) -> bool:
    return bool(KID_RE.match(kid))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="JWT & JWKS KeyRotation & AlgorithmConfusion Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-alg", nargs=2, metavar=("ALG", "ALLOWLIST_CSV"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_alg:
        alg, csv_a = args.check_alg
        ok = is_alg_safe(alg, [x.strip() for x in csv_a.split(",") if x.strip()])
        print(json.dumps({"alg": alg, "safe": ok}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_jwt_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
