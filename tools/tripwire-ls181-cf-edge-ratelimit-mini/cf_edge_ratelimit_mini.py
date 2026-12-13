#!/usr/bin/env python3
"""CFEdgeRateLimit Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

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
    ('MCFE001', 'CRITICAL', 'Rate limiter explicitly disabled in Worker handler', 'Enable sliding-window edge rate limiting on all public routes.', '"?rate_limit_enabled"?\\s*[:=]\\s*(?:false|False)'),
    ('MCFE002', 'HIGH', 'Trusting spoofable X-Forwarded-For instead of CF-Connecting-IP', 'Key rate limits on CF-Connecting-IP header instead of X-Forwarded-For.', 'X-Forwarded-For'),
    ('MCFE003', 'CRITICAL', 'Turnstile server-side siteverify skipped or disabled', 'Verify cf-turnstile-response server-side before mutating state.', '"?skip_turnstile_verify"?\\s*[:=]\\s*(?:true|True)'),
    ('MCFE004', 'CRITICAL', 'Unsanitized template literal interpolation in D1 .prepare() SQL', "Use parameterized D1 .prepare('... WHERE id = ?').bind(id).", '\\.prepare\\s*\\(\\s*`[^`]*\\$\\{'),
    ('MCFE005', 'CRITICAL', 'Public R2 bucket bound without Workers auth or presigned URL', 'Keep R2 buckets private and serve via short-lived presigned URLs.', '"?r2_public_bucket"?\\s*[:=]\\s*(?:true|True)'),
    ('MCFE006', 'HIGH', 'R2 presigned URL TTL exceeds 3600 seconds', 'Cap R2 presigned URL TTL at <= 900 seconds (max 3600s).', '"?r2_presign_ttl_seconds"?\\s*[:=]\\s*(?:[4-9]\\d{3}|[1-9]\\d{4,})'),
    ('MCFE007', 'CRITICAL', "Wildcard CORS Access-Control-Allow-Origin '*' configured", 'Echo only explicit allowlisted origins with Vary: Origin.', 'Access-Control-Allow-Origin[\'\\"]?\\s*:\\s*[\'\\"]\\*[\'\\"]'),
    ('MCFE008', 'HIGH', 'Plaintext secret placed in wrangler.toml [vars]', 'Use `wrangler secret put` instead of plaintext [vars] secrets.', 'API_SECRET\\s*=\\s*[\\"\'][^\\"\']{8,}[\\"\']')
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
        "tool": "CFEdgeRateLimit Mini",
        "version": VERSION,
        "rules_total": len(RULES),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "score": sc,
        "grade": grade,
        "findings": findings,
    }


def sanitize_r2_key_mini(tenant_id: str, raw_key: str) -> bool:
    if not tenant_id or not re.fullmatch(r"[a-zA-Z0-9_-]{2,32}", tenant_id):
        return False
    if not raw_key or ".." in raw_key or raw_key.startswith("/") or "\\" in raw_key or "\x00" in raw_key:
        return False
    return True


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="CFEdgeRateLimit Mini")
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
