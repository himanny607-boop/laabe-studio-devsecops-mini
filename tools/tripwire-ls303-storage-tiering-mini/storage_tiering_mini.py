#!/usr/bin/env python3
"""StorageTiering Mini (LS-303 Companion) — Open-Source MIT Companion to LS-303 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "S3_INTELLIGENT_TIERING_AUTO": [
        "S3-IntTier-Frequent-Infrequent-Deep",
        0.68,
        285000,
        68.0
    ],
    "S3_GLACIER_DEEP_ARCHIVE_90D": [
        "Glacier-Instant-Flex-DeepArchive-90d",
        0.72,
        340000,
        72.0
    ],
    "GCS_AUTOCLASS_ARCHIVE_SHIELD": [
        "GCS-Autoclass-Nearline-Coldline-365d",
        0.66,
        268000,
        66.0
    ],
    "AZURE_BLOB_COOL_COLD_LIFECYCLE": [
        "Azure-Hot-Cool-Cold-Archive-Rule",
        0.65,
        256000,
        65.0
    ],
    "ABORT_MULTIPART_UPLOAD_7D": [
        "Reap-Stalled-MPU-Fragments-7Days",
        0.62,
        224000,
        62.0
    ],
    "NONCURRENT_VERSION_EXPIRY_30D": [
        "Cap-3-Versions-Expire-After-30d",
        0.67,
        276000,
        67.0
    ]
}
RULES = [
    ('STGCM001', 'CRITICAL', 'Abort Incomplete Multipart Uploads <= 7d', 'Enforce AbortIncompleteMultipartUpload <= 7 days on 100% S3, GCS, and Azure Blob buckets', lambda c: 0 <= float(c.get('max_mpu_abort_days', 999999)) <= 7.0),
    ('STGCM002', 'CRITICAL', 'S3 Intelligent-Tiering / Autoclass On', 'Enable S3 Intelligent-Tiering or GCS Autoclass on buckets >= 1 TB with unpredictable access patterns', lambda c: bool(c.get('intelligent_tiering_enabled'))),
    ('STGCM003', 'CRITICAL', 'Noncurrent Version Expiry <= 30 Days', 'Expire noncurrent object versions after <= 30 days and retain <= 3 versions on versioned buckets', lambda c: 0 <= float(c.get('max_noncurrent_version_days', 999999)) <= 30.0),
    ('STGCM004', 'CRITICAL', 'Cold Log & Compliance Archive >= 90d', 'Transition logs, SIEM traces, and audit exports > 30d to Glacier Flexible/Deep Archive or Azure Archive', lambda c: bool(c.get('cold_glacier_lifecycle_on'))),
    ('STGCM005', 'CRITICAL', 'Zero-NAT S3/GCS VPC Gateway Endpoints', 'Route 100% private VPC object-storage traffic via free Gateway Endpoints instead of $0.045/GB NAT', lambda c: bool(c.get('vpc_storage_endpoint_active'))),
    ('STGCM006', 'CRITICAL', 'S3 Bucket Keys Enabled (99% KMS Cut)', 'Enable S3 Bucket Keys on SSE-KMS encrypted buckets to cut KMS API request bills by up to 99%', lambda c: bool(c.get('s3_bucket_keys_enabled'))),
    ('STGCM007', 'CRITICAL', 'Zero Public Internet Egress via CDN/R2', 'Serve public assets, installers, and weights via CloudFront OAC / Cloudflare R2 instead of raw S3 egress', lambda c: bool(c.get('zero_egress_cdn_r2_active'))),
    ('STGCM008', 'CRITICAL', 'Expired Delete Marker Purge Enabled', 'Configure `ExpiredObjectDeleteMarker: true` lifecycle cleanup across all versioned buckets', lambda c: bool(c.get('delete_markers_purged'))),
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
    p = argparse.ArgumentParser(description='StorageTiering Mini (LS-303 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-storage-waste', nargs=4, metavar=('PROFILE', 'TOTAL_OBJECT_TB', 'MONTHLY_STORAGE_USD', 'COLD_DATA_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_storage_waste')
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
