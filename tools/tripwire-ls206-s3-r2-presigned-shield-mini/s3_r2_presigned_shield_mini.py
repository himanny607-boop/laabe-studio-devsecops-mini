#!/usr/bin/env python3
"""AWS S3 & Cloudflare R2 Presigned URL & Leak Shield Mini (MIT · 8 Core Rules · LS-206 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "OBJM001", "severity": "CRITICAL", "title": "Block Public Access disabled or R2 r2.dev exposed"},
    {"rule_id": "OBJM002", "severity": "CRITICAL", "title": "HTTPS aws:SecureTransport Deny policy missing"},
    {"rule_id": "OBJM003", "severity": "CRITICAL", "title": "Default SSE-KMS/CMK encryption disabled"},
    {"rule_id": "OBJM004", "severity": "CRITICAL", "title": "Presigned PUT URL TTL exceeds 900 seconds"},
    {"rule_id": "OBJM005", "severity": "HIGH", "title": "Legacy S3 ACLs enabled instead of BucketOwnerEnforced"},
    {"rule_id": "OBJM006", "severity": "HIGH", "title": "Object versioning or Object Lock WORM disabled"},
    {"rule_id": "OBJM007", "severity": "HIGH", "title": "Wildcard CORS AllowedOrigins '*' configured"},
    {"rule_id": "OBJM008", "severity": "HIGH", "title": "Legacy SigV2 allowed instead of SigV4-only"},
]


def audit_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not bool(cfg.get("block_public_access", False)) or bool(cfg.get("r2_dev_public_enabled", False)):
        out.append(RULES[0])
    if not bool(cfg.get("enforce_https_secure_transport", False)):
        out.append(RULES[1])
    if str(cfg.get("default_encryption", "")).lower() not in {"sse-kms", "kms", "sse-c"}:
        out.append(RULES[2])
    if int(cfg.get("presigned_put_max_ttl_sec", 9999)) > 900:
        out.append(RULES[3])
    if str(cfg.get("object_ownership", "")).lower() != "bucketownerenforced":
        out.append(RULES[4])
    if not (bool(cfg.get("versioning_enabled", False)) and bool(cfg.get("object_lock_enabled", False))):
        out.append(RULES[5])
    if "*" in [str(o) for o in cfg.get("cors_allowed_origins", ["*"])]:
        out.append(RULES[6])
    if str(cfg.get("signature_version", "")).lower() != "s3v4":
        out.append(RULES[7])
    return out


def is_safe_tenant_key(tenant_prefix: str, key: str) -> bool:
    if not key or key.startswith("/") or ".." in key or "\\" in key:
        return False
    p = tenant_prefix.rstrip("/") + "/"
    return key.startswith(p) and len(key) > len(p)


def is_valid_put_ttl(ttl_sec: int) -> bool:
    return 1 <= ttl_sec <= 900


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="S3 & R2 Presigned Leak Shield Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-key", nargs=2, metavar=("TENANT_PREFIX", "OBJECT_KEY"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_key:
        ok = is_safe_tenant_key(args.check_key[0], args.check_key[1])
        print(json.dumps({"prefix": args.check_key[0], "key": args.check_key[1], "safe": ok}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
