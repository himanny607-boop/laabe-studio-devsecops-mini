#!/usr/bin/env python3
"""Multi-Cloud Secrets Rotation, Vault & KMS Envelope Mini (MIT · 8 Core Rules · LS-210 Companion)."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "MCSM001", "severity": "CRITICAL", "title": "Hardcoded cloud key, Vault token, or private key material detected"},
    {"rule_id": "MCSM002", "severity": "CRITICAL", "title": "Envelope encryption disabled (missing DEK/KEK split)"},
    {"rule_id": "MCSM003", "severity": "CRITICAL", "title": "Weak or unauthenticated DEK cipher (must use AES-256-GCM or ChaCha20-Poly1305)"},
    {"rule_id": "MCSM004", "severity": "CRITICAL", "title": "HashiCorp Vault root token used by runtime workloads or CI/CD"},
    {"rule_id": "MCSM005", "severity": "CRITICAL", "title": "Wildcard principal (*) or kms:* granted in KMS key policy"},
    {"rule_id": "MCSM006", "severity": "HIGH", "title": "Secret rotation cadence disabled or exceeds 90 days"},
    {"rule_id": "MCSM007", "severity": "HIGH", "title": "Dual-secret overlap grace window < 15 minutes during cutover"},
    {"rule_id": "MCSM008", "severity": "HIGH", "title": "Envelope payload missing AAD / EncryptionContext binding"},
]

APPROVED_CIPHERS = {"AES-256-GCM", "CHACHA20-POLY1305"}
SECRET_RE = re.compile(r"AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|hvs\.[A-Za-z0-9_-]{20,}")


def audit_secrets_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if bool(cfg.get("hardcoded_secrets_found", False)) or SECRET_RE.search(json.dumps(cfg)):
        out.append(RULES[0])
    if not bool(cfg.get("envelope_enabled", False)):
        out.append(RULES[1])
    if str(cfg.get("cipher", "")).upper() not in APPROVED_CIPHERS:
        out.append(RULES[2])
    if bool(cfg.get("vault_root_token_used", False)):
        out.append(RULES[3])
    if bool(cfg.get("kms_wildcard_policy", False)):
        out.append(RULES[4])
    if not bool(cfg.get("auto_rotation_enabled", False)) or int(cfg.get("rotation_days", 365)) > 90:
        out.append(RULES[5])
    if int(cfg.get("dual_secret_grace_minutes", 0)) < 15:
        out.append(RULES[6])
    if not bool(cfg.get("aad_context_bound", False)):
        out.append(RULES[7])
    return out


def is_envelope_valid(cipher: str, dek_bits: int, nonce_bits: int, aad_bound: bool) -> bool:
    return cipher.upper() in APPROVED_CIPHERS and dek_bits >= 256 and nonce_bits == 96 and aad_bound


def is_rotation_window_valid(rotation_days: int, grace_minutes: int) -> bool:
    return 1 <= rotation_days <= 90 and 15 <= grace_minutes <= 1440


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Multi-Cloud Secrets Rotation & KMS Envelope Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-envelope", nargs=3, metavar=("CIPHER", "DEK_BITS", "NONCE_BITS"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_envelope:
        ciph, db, nb = args.check_envelope
        ok = is_envelope_valid(ciph, int(db), int(nb), True)
        print(json.dumps({"cipher": ciph, "dek_bits": int(db), "nonce_bits": int(nb), "valid": ok}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_secrets_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
