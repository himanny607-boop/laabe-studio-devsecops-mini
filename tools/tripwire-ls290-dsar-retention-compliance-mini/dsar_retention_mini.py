#!/usr/bin/env python3
"""DsarRetentionCompliance Mini (LS-290 Companion) — Open-Source MIT Companion to LS-290 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "GDPR_ART17_30D_ERASURE_SLA": [
        "GDPR-Art17-30d-Cascade-Purge",
        0.65,
        276000,
        65.0
    ],
    "CCPA_CPRA_45D_OPT_OUT_SYNC": [
        "CCPA-CPRA-45d-GPC-Delete",
        0.63,
        258000,
        63.0
    ],
    "EU_AI_ACT_TRAINING_OPT_OUT": [
        "EU-AI-Act-Corpus-Unlearn",
        0.65,
        282000,
        65.0
    ],
    "BACKUP_KMS_CRYPTO_SHREDDING": [
        "PerTenant-KMS-CryptoShred",
        0.64,
        268000,
        64.0
    ],
    "VECTORDB_RAG_CHUNK_UNLEARN": [
        "VectorDB-Tenant-Chunk-Purge",
        0.63,
        262000,
        63.0
    ],
    "WAREHOUSE_SNOWFLAKE_TTL_PURGE": [
        "Snowflake-BQ-Iceberg-TTL",
        0.61,
        246000,
        61.0
    ]
}
RULES = [
    ('DSARM001', 'CRITICAL', 'GDPR 30d / CCPA 45d SLA <= 30d', 'Enforce <= 30-day end-to-end automated DSAR fulfillment SLA with 15-day internal warning', lambda c: 0 < float(c.get('max_dsar_sla_days', 999999)) <= 30.0),
    ('DSARM002', 'CRITICAL', 'Identity Verification Before Export', 'Require verified OIDC/signed-token identity proofing before releasing DSAR data exports', lambda c: bool(c.get('dsar_identity_verification_on'))),
    ('DSARM003', 'CRITICAL', 'Backup KMS Crypto-Shredding Active', 'Enforce per-subject or per-tenant KMS key shredding / tombstones for immutable backups', lambda c: bool(c.get('backup_crypto_shredding_on'))),
    ('DSARM004', 'CRITICAL', 'Multi-Store Cascade Deletion', 'Propagate erasure across OLTP DB, data warehouse, object store, search, and VectorDB', lambda c: bool(c.get('multi_store_cascade_delete'))),
    ('DSARM005', 'CRITICAL', 'EU AI-Act Training Opt-Out Gate', 'Exclude opted-out / erased subjects from LLM fine-tuning and RAG corpus ingestion', lambda c: bool(c.get('ai_act_training_opt_out_gate'))),
    ('DSARM006', 'CRITICAL', 'Legal Hold Pre-Purge Check', 'Verify active litigation/tax legal-hold flags before executing automated TTL or DSAR purge', lambda c: bool(c.get('legal_hold_conflict_checked'))),
    ('DSARM007', 'CRITICAL', 'Zero Prod PII in Dev/Staging', 'Block unmasked production PII snapshots from entering non-production/test environments', lambda c: bool(c.get('prod_pii_blocked_in_staging'))),
    ('DSARM008', 'CRITICAL', 'Sub-Processor Erasure Webhook', 'Dispatch signed HMAC deletion webhooks to all registered SaaS sub-processors within 24h', lambda c: bool(c.get('subprocessor_webhook_fanout'))),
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
    p = argparse.ArgumentParser(description='DsarRetentionCompliance Mini (LS-290 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-dsar-retention', nargs=4, metavar=('PROFILE', 'DATA_SUBJECT_RECORDS_K', 'ANNUAL_DSAR_REQUESTS', 'AUTO_PURGE_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_dsar_retention')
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
