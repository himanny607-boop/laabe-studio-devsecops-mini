#!/usr/bin/env python3
"""CloudBackup Mini (LS-271 Companion) — Open-Source MIT Companion to LS-271 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "AWS_EBS_ORPHAN_SNAPSHOT_PURGE": [
        "AWS-EBS-DLM-Lifecycle",
        0.56,
        168000,
        56.0
    ],
    "S3_INTELLIGENT_TIERING_LOCK": [
        "S3-Glacier-Instant-Archive",
        0.57,
        174000,
        57.0
    ],
    "GCP_PD_SNAPSHOT_SCHEDULE": [
        "GCP-Compute-MultiRegion-Trim",
        0.53,
        152000,
        53.0
    ],
    "AZURE_MANAGED_DISK_REAPER": [
        "Azure-Unattached-Disk-Sweep",
        0.55,
        162000,
        55.0
    ],
    "IMMUTABLE_BACKUP_VAULT_WORM": [
        "AirGapped-Object-Lock-DR",
        0.58,
        182000,
        58.0
    ],
    "MULTI_CLOUD_FINOPS_BACKUP_HUB": [
        "AWS-GCP-Azure-Unified-DR",
        0.59,
        196000,
        59.0
    ]
}
RULES = [
    ('BKUPM001', 'CRITICAL', 'Orphan Snapshot Purge', 'Purge EBS/PD/Azure snapshots whose parent volume/AMI was deleted > 30d', lambda c: bool(c.get('orphan_snapshots_purged'))),
    ('BKUPM002', 'CRITICAL', 'Unattached Disk GC', 'Reclaim unattached block disks idle > 14 days after archival snapshot', lambda c: bool(c.get('unattached_disks_reclaimed'))),
    ('BKUPM003', 'CRITICAL', 'Immutable WORM Vault', 'Enable S3 Object Lock / Azure Immutable Blob / GCP Bucket Lock', lambda c: bool(c.get('immutable_worm_vault_enabled'))),
    ('BKUPM004', 'CRITICAL', 'Cross-Account DR Copy', 'Replicate prod backups to isolated DR account with delete-deny SCP', lambda c: bool(c.get('cross_account_dr_isolated'))),
    ('BKUPM005', 'CRITICAL', 'KMS CMK Encryption', 'Encrypt all cloud snapshots & backup vaults with customer KMS CMKs', lambda c: bool(c.get('cmk_backup_encryption_on'))),
    ('BKUPM006', 'CRITICAL', 'Automated Restore Test', 'Verify backup integrity via quarterly isolated restore drill', lambda c: bool(c.get('restore_drill_verified'))),
    ('BKUPM007', 'CRITICAL', 'Bucket Lifecycle Rules', 'Enforce lifecycle tiering & 7-day incomplete multipart upload abort', lambda c: bool(c.get('bucket_lifecycle_policy_on'))),
    ('BKUPM008', 'CRITICAL', 'Zero Public Snapshots', 'Block public sharing of EBS snapshots, AMIs, and backup buckets', lambda c: bool(c.get('public_snapshot_blocked'))),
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
    p = argparse.ArgumentParser(description='CloudBackup Mini (LS-271 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-backup', nargs=4, metavar=('PROFILE', 'TOTAL_SNAPSHOT_TB', 'ORPHAN_WASTE_PCT', 'RETENTION_DAYS'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_backup')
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
