#!/usr/bin/env python3
"""DbKmsPii Mini (LS-278 Companion) — Open-Source MIT Companion to LS-278 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "AWS_KMS_CMK_PG_ENVELOPE": [
        "RDS-Aurora-CMK-Envelope-AEAD",
        0.6,
        228000,
        60.0
    ],
    "GCP_CMEK_CLOUD_HSM_VAULT": [
        "CloudSQL-CMEK-HSM-Backed",
        0.59,
        218000,
        59.0
    ],
    "AZURE_KEY_VAULT_BYOK_TDE": [
        "AzureSQL-BYOK-AlwaysEncrypted",
        0.58,
        208000,
        58.0
    ],
    "PCI_DSS_4_PAN_TOKENIZATION": [
        "Format-Preserving-PAN-Vault",
        0.61,
        244000,
        61.0
    ],
    "HIPAA_PHI_FIELD_AEAD_ENC": [
        "AES256-GCM-PHI-Column-Guard",
        0.6,
        232000,
        60.0
    ],
    "SOC2_CC6_AUTOMATIC_KEY_ROTATE": [
        "90Day-DualGrace-KMS-Rotate",
        0.58,
        204000,
        58.0
    ]
}
RULES = [
    ('KMSPM001', 'CRITICAL', 'AES-256-GCM AEAD Mandatory', 'Encrypt all PII/PHI/PAN fields using authenticated AES-256-GCM or ChaCha20-Poly1305', lambda c: bool(c.get('aead_aes256_gcm_enforced'))),
    ('KMSPM002', 'CRITICAL', 'Customer-Managed KMS (CMK)', 'Use HSM-backed CMK/BYOK keys instead of cloud-default shared service keys', lambda c: bool(c.get('cmk_hsm_backed_enabled'))),
    ('KMSPM003', 'CRITICAL', 'KMS Rotation Cadence <= 90d', 'Rotate data-encryption/KMS keys automatically at <= 90 days with dual-key grace', lambda c: 0 < float(c.get('kms_rotation_days', 999999)) <= 90.0),
    ('KMSPM004', 'CRITICAL', 'Zero Raw PAN/CVV Storage', 'Tokenize payment PANs via PCI-DSS vault and never store CVV/CVC post-auth', lambda c: bool(c.get('zero_raw_pan_cvv_stored'))),
    ('KMSPM005', 'CRITICAL', 'TLS 1.3 Verify-Full DB Conn', 'Enforce sslmode=verify-full + TLS 1.3 for all app-to-DB and replica traffic', lambda c: bool(c.get('db_tls_verify_full_on'))),
    ('KMSPM006', 'CRITICAL', 'Envelope DEK/KEK Separation', 'Separate per-tenant Data Encryption Keys (DEKs) from KMS Key Encryption Keys (KEKs)', lambda c: bool(c.get('envelope_dek_kek_split'))),
    ('KMSPM007', 'CRITICAL', 'Zero Secrets in Source/Env', 'Ban hardcoded KMS key material, static salts, or DB passwords in repo/CI logs', lambda c: bool(c.get('zero_hardcoded_key_material'))),
    ('KMSPM008', 'CRITICAL', 'Encrypted Snapshots & Logs', 'Encrypt all DB snapshots, WAL archives, and read replicas with CMK', lambda c: bool(c.get('encrypted_snapshots_wal_on'))),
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
    p = argparse.ArgumentParser(description='DbKmsPii Mini (LS-278 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-kms-pii', nargs=4, metavar=('PROFILE', 'PROTECTED_PII_RECORDS', 'KMS_KEYS_COUNT', 'COMPLIANCE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_kms_pii')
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
