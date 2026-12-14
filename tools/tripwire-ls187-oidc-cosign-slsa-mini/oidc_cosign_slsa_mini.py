#!/usr/bin/env python3
"""OIDCCosignSLSA Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERSION = "1.0.0"
SEVERITY_PENALTY = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}
SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# (rule_id, severity, title, remediation, regex)
RULES: List[Tuple[str, str, str, str, str]] = [
    ('SLSM001', 'CRITICAL', 'Static cloud secret used instead of OIDC', 'Switch to GitHub Actions OIDC (id-token: write).', '(?:AWS_SECRET_ACCESS_KEY|GCP_SA_KEY)\\s*[:=]'),
    ('SLSM002', 'CRITICAL', 'Workflow permissions: write-all granted', 'Enforce permissions: read-all and minimal job scopes.', 'permissions\\s*:\\s*write-all\\b'),
    ('SLSM003', 'CRITICAL', 'Wildcard OIDC subject claim (repo:*)', 'Pin OIDC sub to exact org/repo and tag ref.', 'oidc_sub\\s*[:=]\\s*[\\"\']?repo:\\*[\\"\']?'),
    ('SLSM004', 'CRITICAL', 'Unpinned GitHub Action tag (@v4/@main)', 'Pin third-party actions to 40-char commit SHA.', 'uses\\s*:\\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(?:main|master|v\\d+)\\b'),
    ('SLSM005', 'CRITICAL', 'Cosign keyless signing disabled', 'Enable cosign_keyless_enabled: true.', 'cosign_keyless_enabled\\s*[:=]\\s*(?:false|False|0)\\b'),
    ('SLSM006', 'CRITICAL', 'Rekor transparency log skipped (--insecure-ignore-tlog)', 'Remove --insecure-ignore-tlog.', '(?:--insecure-ignore-tlog|verify_rekor_tlog\\s*[:=]\\s*(?:false|False|0)\\b)'),
    ('SLSM007', 'HIGH', 'Signing mutable tag :latest instead of @sha256 digest', 'Sign immutable @sha256:<64-hex> digest only.', 'cosign\\s+sign\\b[^\\n]*:latest\\b'),
    ('SLSM008', 'HIGH', 'SLSA Level-3 provenance generator disabled', 'Enable slsa_provenance_enabled: true.', 'slsa_provenance_enabled\\s*[:=]\\s*(?:false|False|0)\\b'),
]


def scan_text(text: str, filename: str = "<input>") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    lines = text.splitlines()
    for rid, sev, title, rem, pat in RULES:
        rx = re.compile(pat, re.IGNORECASE)
        hit_line: Optional[int] = None
        for idx, line in enumerate(lines, start=1):
            st = line.strip()
            if not st or st.startswith("#") or st.startswith("//"):
                continue
            if rx.search(line):
                hit_line = idx
                break
        if hit_line is not None:
            findings.append({
                "rule_id": rid,
                "severity": sev,
                "title": title,
                "file": filename,
                "line": hit_line,
                "remediation": rem,
            })
    return findings


def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    deduct = sum(SEVERITY_PENALTY.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - deduct)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 50 else "F"
    return score, grade


def is_sha_pinned(uses_ref: str) -> Dict[str, Any]:
    parts = uses_ref.rsplit("@", 1)
    pinned = len(parts) == 2 and bool(re.fullmatch(r"[0-9a-f]{40}", parts[1], re.I))
    return {"uses": uses_ref, "sha_pinned": pinned}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="OIDCCosignSLSA Mini — Zero-Dep MIT Offline Validator")
    parser.add_argument("--scan", type=str, help="File or directory to scan")
    parser.add_argument("--fail-on", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    parser.add_argument("--list-rules", action="store_true", help="List all 8 core rules")
    parser.add_argument("--check-sha-pin", type=str, default=None, help="Verify if an action uses: ref is 40-char SHA pinned")
    parser.add_argument("--version", action="version", version=f"OIDCCosignSLSA Mini {VERSION}")
    args = parser.parse_args(argv)

    if args.list_rules:
        for r in RULES:
            print(f"{r[0]} [{r[1]}] {r[2]} — {r[3]}")
        return 0

    if args.check_sha_pin:
        res = is_sha_pinned(args.check_sha_pin)
        print(json.dumps(res, indent=2))
        return 0 if res["sha_pinned"] else 1

    if not args.scan:
        parser.print_help()
        return 2

    target = Path(args.scan)
    if not target.exists():
        print(json.dumps({"error": f"Not found: {args.scan}"}))
        return 2

    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    all_findings: List[Dict[str, Any]] = []
    for f in files:
        all_findings.extend(scan_text(f.read_text(encoding="utf-8", errors="ignore"), f.name))

    score, grade = compute_score(all_findings)
    print(json.dumps({
        "tool": "OIDCCosignSLSA Mini",
        "version": VERSION,
        "rules_total": len(RULES),
        "files_scanned": len(files),
        "total_findings": len(all_findings),
        "score": score,
        "grade": grade,
        "findings": all_findings,
    }, indent=2))

    if args.fail_on:
        thresh = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f["severity"], 0) >= thresh for f in all_findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
