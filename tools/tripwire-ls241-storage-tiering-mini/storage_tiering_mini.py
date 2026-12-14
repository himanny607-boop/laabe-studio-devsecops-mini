#!/usr/bin/env python3
"""LS-241 MIT Mini — AWS S3, CloudFront & Cloudflare R2 Storage Tiering Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[str, float]] = {
    "SAAS_USER_UPLOADS_S3_R2": ("S3+R2", 0.62),
    "VIDEO_MEDIA_CDN_CLOUDFRONT": ("S3+CF", 0.72),
    "AI_CHECKPOINTS_MODEL_WEIGHTS": ("S3+R2", 0.68),
    "COMPLIANCE_7YR_LOG_ARCHIVE": ("GlacierDeep", 0.88),
    "ECOMMERCE_PRODUCT_ASSETS": ("R2+CDN", 0.76),
    "DATALAKE_PARQUET_ICEBERG": ("S3-IT", 0.58),
    "CI_CD_BUILD_ARTIFACTS_CACHE": ("R2-ZeroEgress", 0.80),
    "BACKUP_SNAPSHOTS_DR": ("S3-GlacierIR", 0.74),
    "MULTI_REGION_STATIC_HOSTING": ("CF-R2-Edge", 0.75),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("STORM001", "CRITICAL", "S3 Intelligent-Tiering or lifecycle transition enabled", lambda c: bool(c.get("intelligent_tiering_enabled"))),
    Rule("STORM002", "CRITICAL", "AbortIncompleteMultipartUpload rule <= 7 days", lambda c: int(c.get("abort_multipart_days_max", 999)) <= 7),
    Rule("STORM003", "CRITICAL", "High-egress downloads offloaded to Cloudflare R2 or CDN", lambda c: bool(c.get("high_egress_offloaded_r2_cdn"))),
    Rule("STORM004", "CRITICAL", "AWS S3 VPC Gateway Endpoint eliminates NAT Gateway fee", lambda c: bool(c.get("s3_vpc_gateway_endpoint_active"))),
    Rule("STORM005", "CRITICAL", "CloudFront OAC blocks direct S3 URL bypass egress", lambda c: bool(c.get("cloudfront_oac_enforced"))),
    Rule("STORM006", "HIGH", "Noncurrent object versions expired <= 90 days", lambda c: int(c.get("noncurrent_version_expire_days_max", 9999)) <= 90),
    Rule("STORM007", "HIGH", "S3 KMS Bucket Keys enabled to cut KMS API costs", lambda c: bool(c.get("s3_kms_bucket_key_enabled"))),
    Rule("STORM008", "HIGH", "SHA-256 tamper seal generated on FinOps storage audit", lambda c: bool(c.get("storage_audit_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_tiering(profile: str, hot_tb: float, cold_tb: float, egress_tb: float) -> dict[str, Any]:
    stack, disc = PROFILES.get(profile.upper(), ("S3+R2", 0.62))
    ht, ct, eg = max(1.0, float(hot_tb)), max(0.0, float(cold_tb)), max(0.0, float(egress_tb))
    base = (ht + ct) * 1024.0 * 0.023 + eg * 1024.0 * 0.09
    opt = ht * 1024.0 * 0.015 + ct * 1024.0 * 0.023 * (1.0 - disc) + eg * 1024.0 * 0.09 * 0.25
    sav = max(0.0, base - opt)
    sha = hashlib.sha256(f"{profile.upper()}:{ht:.1f}:{sav:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "provider_stack": stack,
        "baseline_monthly_usd": round(base, 2),
        "monthly_savings_usd": round(sav, 2),
        "annual_savings_usd": round(sav * 12.0, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-241 MIT Mini — S3/CloudFront/R2 Storage Tiering Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-tiering", nargs=4, metavar=("PROFILE", "HOT_TB", "COLD_TB", "EGRESS_TB"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.analyze_tiering:
        pr, ht, ct, eg = args.analyze_tiering
        print(json.dumps(analyze_tiering(pr, float(ht), float(ct), float(eg)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
