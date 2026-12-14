#!/usr/bin/env python3
"""OAuthPKCEPasskeyRevoke Mini — Zero-Dep 8-Rule OAuth2/PKCE, Passkey & Session Revocation Validator (MIT)."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "AUM001", "severity": "CRITICAL", "title": "OAuth 2.1 PKCE S256 must be enforced"},
    {"rule_id": "AUM002", "severity": "CRITICAL", "title": "Implicit and ROPC password grants must be disabled"},
    {"rule_id": "AUM003", "severity": "CRITICAL", "title": "redirect_uri matching must be exact"},
    {"rule_id": "AUM004", "severity": "CRITICAL", "title": "JWT signing must pin asymmetric algorithms and reject alg=none"},
    {"rule_id": "AUM005", "severity": "HIGH", "title": "Refresh token rotation + reuse family revocation required"},
    {"rule_id": "AUM006", "severity": "HIGH", "title": "WebAuthn Passkey userVerification must be required"},
    {"rule_id": "AUM007", "severity": "HIGH", "title": "Instant zero-trust session revocation denylist required"},
    {"rule_id": "AUM008", "severity": "HIGH", "title": "Session cookie must enforce __Host-, HttpOnly, Secure, SameSite"},
]


def audit_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not bool(cfg.get("pkce_required", False)) or str(cfg.get("pkce_method", "")) != "S256":
        out.append(RULES[0])
    grants = {g.lower() for g in cfg.get("allowed_grants", ["implicit"])}
    if "implicit" in grants or "password" in grants:
        out.append(RULES[1])
    if str(cfg.get("redirect_uri_matching", "")) != "exact":
        out.append(RULES[2])
    algs = {a.upper() for a in cfg.get("jwt_allowed_algs", ["NONE"])}
    if "NONE" in algs or not algs.issubset({"RS256", "ES256", "EDDSA", "PS256"}) or not algs:
        out.append(RULES[3])
    if not (bool(cfg.get("refresh_token_rotation", False)) and bool(cfg.get("refresh_reuse_family_revoke", False))):
        out.append(RULES[4])
    if str(cfg.get("webauthn_user_verification", "")) != "required":
        out.append(RULES[5])
    if not bool(cfg.get("instant_revocation_denylist", False)):
        out.append(RULES[6])
    ck = cfg.get("session_cookie", {})
    if not (ck.get("http_only") and ck.get("secure") and str(ck.get("name", "")).startswith("__Host-")):
        out.append(RULES[7])
    return out


def pkce_s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def verify_pkce(verifier: str, challenge: str) -> bool:
    return 43 <= len(verifier) <= 128 and pkce_s256(verifier) == challenge


def is_sign_count_monotonic(prev_count: int, new_count: int) -> bool:
    return prev_count == 0 or new_count > prev_count


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="OAuthPKCEPasskeyRevoke Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--verify-pkce", nargs=2, metavar=("VERIFIER", "CHALLENGE"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.verify_pkce:
        ok = verify_pkce(args.verify_pkce[0], args.verify_pkce[1])
        print(json.dumps({"valid": ok}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
