#!/usr/bin/env python3
"""ZeroTrustAPIKeyRBAC Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

VERSION = "1.0.0"
SEVERITY_PENALTY = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

# (rule_id, severity, title, remediation, regex)
RULES = [
    ('MZTA001', 'CRITICAL', 'Plaintext API key stored in database instead of hash', 'Store only salted SHA-256/HMAC digests of API keys.', '"?store_plaintext_api_key"?\\s*[:=]\\s*(?:true|True)'),
    ('MZTA002', 'CRITICAL', "Non-constant-time '==' used to compare API key digests", 'Use hmac.compare_digest or crypto.timingSafeEqual.', 'api_key_hash\\s*==\\s*'),
    ('MZTA003', 'CRITICAL', 'API key exposed in URL query string (?api_key=...)', 'Accept API keys only in Authorization/X-API-Key headers.', 'request\\.query_params\\.get\\(\\s*[\'\\"]api_key[\'\\"]'),
    ('MZTA004', 'CRITICAL', 'Secret API key exposed to Next.js client via NEXT_PUBLIC_ prefix', 'Keep secrets strictly server-side in Route Handlers.', 'NEXT_PUBLIC_[A-Z0-9_]*(?:API_KEY|SECRET)'),
    ('MZTA005', 'CRITICAL', 'RBAC evaluator defaults to allow on missing policy', 'Enforce strict deny-by-default RBAC.', '"?rbac_default_allow"?\\s*[:=]\\s*(?:true|True)'),
    ('MZTA006', 'CRITICAL', "Wildcard '*:*' scope assigned to default API key", "Issue explicit least-privilege scopes instead of '*:*'.", '"scopes"\\s*:\\s*\\[\\s*"\\*:\\*"\\s*\\]'),
    ('MZTA007', 'CRITICAL', 'Audit log hash-chaining disabled', 'Enable SHA-256 prev_hash -> entry_hash chaining on audit logs.', '"?audit_hash_chain_enabled"?\\s*[:=]\\s*(?:false|False)'),
    ('MZTA008', 'CRITICAL', 'Mutable DELETE/UPDATE executed on append-only audit_logs table', 'Revoke UPDATE/DELETE permissions on audit_logs.', '(?:DELETE\\s+FROM|UPDATE)\\s+audit_logs\\b')
]


def scan_text(text: str, filename: str = "<input>") -> List[Dict]:
    findings: List[Dict] = []
    lines = text.splitlines()
    for rid, sev, title, rem, pat in RULES:
        rx = re.compile(pat, re.IGNORECASE)
        hit_line = None
        for idx, line in enumerate(lines, start=1):
            if rx.search(line):
                hit_line = idx
                break
        if hit_line is None and rx.search(text):
            hit_line = 1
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


def score_findings(findings: List[Dict]) -> int:
    return max(0, 100 - sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in findings))


def audit_target(target: Path) -> Dict:
    files = [target] if target.is_file() else sorted(
        p for p in target.rglob("*") if p.is_file() and p.suffix in (".py", ".ts", ".js", ".json", ".sql", ".toml", ".yml", ".yaml")
    )
    findings: List[Dict] = []
    for f in files:
        findings.extend(scan_text(f.read_text(encoding="utf-8", errors="ignore"), f.name))
    sc = score_findings(findings)
    grade = "A" if sc >= 90 else "B" if sc >= 75 else "C" if sc >= 60 else "F"
    return {
        "tool": "ZeroTrustAPIKeyRBAC Mini",
        "version": VERSION,
        "rules_total": len(RULES),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "score": sc,
        "grade": grade,
        "findings": findings,
    }


def verify_hash_chain_mini(links: List[tuple]) -> bool:
    import hashlib
    prev = "0" * 64
    for payload, expected_hash in links:
        h = hashlib.sha256((prev + "|" + str(payload)).encode("utf-8")).hexdigest()
        if h != expected_hash:
            return False
        prev = h
    return True


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ZeroTrustAPIKeyRBAC Mini")
    ap.add_argument("target", nargs="?", help="File or directory to validate")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="NONE")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "title": r[2], "remediation": r[3]} for r in RULES], indent=2))
        return 0
    if not args.target:
        ap.error("Provide a target path or --list-rules.")
    rep = audit_target(Path(args.target))
    print(json.dumps(rep, indent=2))
    if args.fail_on != "NONE":
        order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        th = order.index(args.fail_on)
        if any(order.index(f["severity"]) >= th for f in rep["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
