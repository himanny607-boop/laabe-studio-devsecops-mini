#!/usr/bin/env python3
"""Zero-Trust Service Mesh mTLS & SPIFFE/SPIRE Mini (MIT · LS-216 Companion)."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

SPIFFE_RE = re.compile(r"^spiffe://([a-z0-9._-]{3,255})(/[A-Za-z0-9._:/-]+)+$")

RULES: list[dict[str, str]] = [
    {"rule_id": "MSHM001", "severity": "CRITICAL", "title": "PeerAuthentication mTLS mode must be STRICT"},
    {"rule_id": "MSHM002", "severity": "CRITICAL", "title": "Workload SPIFFE URI format must be valid"},
    {"rule_id": "MSHM003", "severity": "CRITICAL", "title": "X.509-SVID TTL must be <= 24 hours"},
    {"rule_id": "MSHM004", "severity": "CRITICAL", "title": "Minimum TLS version must be TLS 1.3"},
    {"rule_id": "MSHM005", "severity": "CRITICAL", "title": "Root CA private key must be backed by KMS/HSM"},
    {"rule_id": "MSHM006", "severity": "HIGH", "title": "Dual-CA rotation overlap window must be >= 20%"},
    {"rule_id": "MSHM007", "severity": "CRITICAL", "title": "No wildcard principals (*) in AuthorizationPolicy"},
    {"rule_id": "MSHM008", "severity": "CRITICAL", "title": "Envoy admin interface must bind to 127.0.0.1 and XFCC sanitized"},
]


def is_spiffe_valid(spiffe_id: str, ttl_hours: float) -> bool:
    return bool(SPIFFE_RE.match(spiffe_id.strip())) and 0.0 < ttl_hours <= 24.0


def is_rotation_overlap_safe(ca_ttl_hours: float, overlap_hours: float, dual_bundle: bool) -> bool:
    return dual_bundle and ca_ttl_hours > 0 and overlap_hours >= ca_ttl_hours * 0.20


def audit_mesh_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if str(cfg.get("mtls_mode", "")).upper() != "STRICT":
        out.append(RULES[0])
    if not SPIFFE_RE.match(str(cfg.get("spiffe_id", ""))):
        out.append(RULES[1])
    if float(cfg.get("svid_ttl_hours", 999)) > 24.0:
        out.append(RULES[2])
    if str(cfg.get("min_tls_version", "")) != "1.3":
        out.append(RULES[3])
    if str(cfg.get("root_ca_backend", "")).lower() not in {"kms", "hsm", "vault-pki", "aws-pca", "gcp-cas"}:
        out.append(RULES[4])
    if float(cfg.get("ca_overlap_pct", 0)) < 20.0:
        out.append(RULES[5])
    if cfg.get("wildcard_principals", True):
        out.append(RULES[6])
    if str(cfg.get("envoy_admin_bind", "")) != "127.0.0.1" or not cfg.get("xfcc_sanitized", False):
        out.append(RULES[7])
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Service Mesh mTLS & SPIFFE/SPIRE Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-spiffe", nargs=2, metavar=("SPIFFE_ID", "TTL_HOURS"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_spiffe:
        sid, ttl = args.check_spiffe[0], float(args.check_spiffe[1])
        ok = is_spiffe_valid(sid, ttl)
        print(json.dumps({"spiffe_id": sid, "ttl_hours": ttl, "valid": ok}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_mesh_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
