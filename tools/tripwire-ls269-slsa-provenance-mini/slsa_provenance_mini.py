#!/usr/bin/env python3
"""SlsaProvenance Mini (LS-269 Companion) — Open-Source MIT Companion to LS-269 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "GITHUB_SLSA_L3_GENERATOR": [
        "Isolated-SLSA-v1-Builder",
        0.56,
        168000,
        56.0
    ],
    "SIGSTORE_COSIGN_OIDC_GATE": [
        "Keyless-Fulcio-Cosign",
        0.55,
        162000,
        55.0
    ],
    "OCI_DIGEST_ADMISSION_LOCK": [
        "Kyverno-SHA256-Verify",
        0.54,
        156000,
        54.0
    ],
    "EPHEMERAL_ARC_RUNNER_POOL": [
        "Single-Use-VM-Runner",
        0.54,
        154000,
        54.0
    ],
    "PR_TARGET_INJECTION_GUARD": [
        "Safe-Fork-CI-Isolation",
        0.55,
        160000,
        55.0
    ],
    "ENTERPRISE_SLSA_L3_WAR_ROOM": [
        "EO14028-CRA-SLSA-Ready",
        0.59,
        194000,
        59.0
    ]
}
RULES = [
    ('SLSAM001', 'CRITICAL', '40-Hex SHA Pinning', 'Pin all external CI actions and reusable workflows to immutable 40-char SHAs', lambda c: bool(c.get('ci_actions_sha_pinned'))),
    ('SLSAM002', 'CRITICAL', 'SLSA v1.0 Provenance', 'Generate non-falsifiable SLSA Level-3 provenance via isolated trusted builder', lambda c: bool(c.get('slsa_l3_provenance_generated'))),
    ('SLSAM003', 'CRITICAL', 'Keyless OIDC Sigstore', 'Sign release binaries & OCI images using ephemeral OIDC + Sigstore Cosign', lambda c: bool(c.get('oidc_keyless_sigstore_signed'))),
    ('SLSAM004', 'CRITICAL', 'Rekor TLog Verified', 'Record and verify artifact provenance signatures in Rekor transparency log', lambda c: bool(c.get('rekor_tlog_verified'))),
    ('SLSAM005', 'CRITICAL', 'Ephemeral Runner', 'Execute release builds strictly on single-use ephemeral isolated runners', lambda c: bool(c.get('ephemeral_isolated_runner'))),
    ('SLSAM006', 'CRITICAL', 'Signed Git Commits', 'Require verified SSH/GPG cryptographic signatures on commits & release tags', lambda c: bool(c.get('signed_git_commits_enforced'))),
    ('SLSAM007', 'CRITICAL', 'Protected Release', 'Require >= 2 reviewer approvals & block force-push on protected branches', lambda c: bool(c.get('release_branch_protected_2rev'))),
    ('SLSAM008', 'CRITICAL', 'Admission Verify Gate', 'Verify SLSA L3 provenance & Cosign signature at K8s/cloud deploy admission', lambda c: bool(c.get('prod_admission_verify_enforced'))),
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
    p = argparse.ArgumentParser(description='SlsaProvenance Mini (LS-269 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-slsa', nargs=4, metavar=('PROFILE', 'MONTHLY_RELEASES', 'SIGNED_ARTIFACTS_PCT', 'UNPINNED_DEPS_COUNT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_slsa')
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
