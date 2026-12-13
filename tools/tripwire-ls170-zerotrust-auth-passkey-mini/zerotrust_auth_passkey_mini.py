#!/usr/bin/env python3
"""ZeroTrustAuthPasskey Mini — MIT Open-Source Companion for LS-170 ($29 170th Edition).

8 core Zero-Trust Auth rules (ZTAM001-ZTAM008) + JWKS zero-downtime rotation buffer planner.
Zero third-party dependencies. Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    pattern: str
    fix: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("ZTAM001", "CRITICAL", "JWT alg:none or signature verification disabled",
             r"(?:alg['\"]?\s*[:=]\s*['\"]none['\"]|verify_signature['\"]?\s*[:=]\s*(?:False|false))",
             "Enforce cryptographic signature checks and pin explicit algorithms allowlist."),
    MiniRule("ZTAM002", "CRITICAL", "Bearer JWT stored in browser localStorage/sessionStorage",
             r"(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"][^'\"]*(?:token|jwt|auth)",
             "Use HttpOnly, Secure, SameSite=Lax cookies for session tokens."),
    MiniRule("ZTAM003", "CRITICAL", "WebAuthn Passkey userVerification set to discouraged",
             r"userVerification\s*[:=]\s*['\"]discouraged['\"]",
             "Require userVerification: 'required' for phishing-resistant Passkey auth."),
    MiniRule("ZTAM004", "CRITICAL", "OAuth 2.0 Implicit grant or PKCE plain downgrade",
             r"(?:response_type\s*[:=]\s*['\"]token['\"]|code_challenge_method\s*[:=]\s*['\"]plain['\"])",
             "Use OAuth 2.1 Authorization Code + PKCE S256 exclusively."),
    MiniRule("ZTAM005", "CRITICAL", "Wildcard OAuth redirect_uri configured",
             r"redirect_uri\s*[:=]\s*['\"][^'\"]*\*[^'\"]*['\"]",
             "Pin exact HTTPS redirect_uri strings with byte-for-byte allowlist checks."),
    MiniRule("ZTAM006", "CRITICAL", "Session cookie missing HttpOnly or Secure flag",
             r"(?:httponly|httpOnly|cookie_secure)\s*[:=]\s*(?:False|false)",
             "Always set HttpOnly=True, Secure=True, SameSite=Lax and __Host- prefix."),
    MiniRule("ZTAM007", "HIGH", "Refresh token reuse detection or rotation disabled",
             r"(?:refresh_token_rotation|refresh_reuse_detection)\s*[:=]\s*(?:False|false)",
             "Rotate refresh tokens on every use and revoke the entire family on replay."),
    MiniRule("ZTAM008", "CRITICAL", "Weak fast hash (MD5/SHA1/SHA256) used for passwords",
             r"password_hash_algo\s*[:=]\s*['\"](?:md5|sha1|sha256)['\"]",
             "Use Argon2id or scrypt with per-user random salt."),
)


def scan_text(text: str, filename: str = "auth.py") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for r in RULES:
        rx = re.compile(r.pattern, re.IGNORECASE)
        for line_no, line in enumerate(text.splitlines(), start=1):
            if rx.search(line):
                findings.append({
                    "rule_id": r.rule_id, "severity": r.severity, "title": r.title,
                    "file": filename, "line": line_no, "fix": r.fix,
                })
    return findings


def compute_jwks_buffers(access_ttl_sec: int = 600, jwks_cache_ttl_sec: int = 300) -> dict[str, int]:
    """Return safe pre-publish and post-retire overlap buffers in seconds."""
    pre_publish = max(600, int(jwks_cache_ttl_sec) * 3)
    grace_retire = max(1800, int(access_ttl_sec) * 2 + int(jwks_cache_ttl_sec))
    return {
        "access_ttl_sec": int(access_ttl_sec),
        "jwks_cache_ttl_sec": int(jwks_cache_ttl_sec),
        "pre_publish_buffer_sec": pre_publish,
        "grace_retire_buffer_sec": grace_retire,
        "zero_trust_ttl_ok": int(access_ttl_sec <= 900),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="ZeroTrustAuthPasskey Mini (LS-170 170th Edition MIT Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--scan", type=Path, default=None)
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)
    if args.list_rules:
        if args.as_json:
            print(json.dumps([asdict(r) for r in RULES], indent=2))
        else:
            for r in RULES:
                print(f"{r.rule_id} [{r.severity}] {r.title}")
        return 0
    if args.scan:
        if not args.scan.exists():
            return 2
        findings = scan_text(args.scan.read_text(encoding="utf-8", errors="ignore"), args.scan.name)
        print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
        return 1 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
