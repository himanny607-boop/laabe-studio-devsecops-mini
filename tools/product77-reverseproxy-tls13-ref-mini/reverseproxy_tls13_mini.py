#!/usr/bin/env python3
"""ReverseProxyTLS13Ref Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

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
    ('RPXM001', 'CRITICAL', 'Deprecated SSLv3/TLSv1/TLSv1.1 protocol enabled', 'Restrict ssl_protocols strictly to TLSv1.2 TLSv1.3.', r'\bssl_protocols\b[^\n;]*(?:SSLv2|SSLv3|TLSv1(?:\.[01])?(?!\.\d)\b)'),
    ('RPXM002', 'CRITICAL', 'Cloudflare Tunnel noTLSVerify: true disables origin TLS validation', 'Set noTLSVerify: false with originServerName.', r'\bnoTLSVerify\s*:\s*true\b'),
    ('RPXM003', 'CRITICAL', 'Caddy auto_https off disables automatic TLS encryption', 'Enable Caddy automatic HTTPS with TLS 1.2/1.3.', r'\bauto_https\s+off\b'),
    ('RPXM004', 'CRITICAL', 'Nginx autoindex on exposes raw directory listings', 'Set autoindex off; across all production blocks.', r'\bautoindex\s+on\s*;'),
    ('RPXM005', 'CRITICAL', 'Weak legacy TLS cipher (RC4/3DES/DES/MD5/NULL) enabled', 'Configure AEAD-only TLS 1.2/1.3 ciphers.', r'\bssl_ciphers\b[^\n;]*(?:RC4|3DES|DES|MD5|EXPORT|NULL)'),
    ('RPXM006', 'HIGH', 'Nginx server_tokens on leaks version banner', 'Set server_tokens off; in http block.', r'\bserver_tokens\s+on\s*;'),
    ('RPXM007', 'HIGH', 'Caddy admin API bound to 0.0.0.0 allows remote config takeover', 'Bind admin API strictly to 127.0.0.1:2019.', r'\badmin\s+0\.0\.0\.0:\d+'),
    ('RPXM008', 'HIGH', 'Cloudflare Tunnel metrics bound to 0.0.0.0', 'Bind cloudflared metrics strictly to 127.0.0.1:20241.', r'\bmetrics\s*:\s*0\.0\.0\.0:\d+'),
]


def scan_text(text: str, filename: str = "<input>") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    lines = text.splitlines()
    for rid, sev, title, rem, pat in RULES:
        rx = re.compile(pat, re.IGNORECASE)
        hit_line: Optional[int] = None
        for idx, line in enumerate(lines, start=1):
            st = line.strip()
            if st.startswith("#") or st.startswith("--"):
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
    penalty = sum(SEVERITY_PENALTY.get(f["severity"], 2) for f in findings)
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return score, grade


def scan_path(target: Path) -> Dict[str, Any]:
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    all_findings: List[Dict[str, Any]] = []
    for f in files:
        rel = f.name if target.is_file() else str(f.relative_to(target))
        all_findings.extend(scan_text(f.read_text(encoding="utf-8", errors="replace"), rel))
    score, grade = compute_score(all_findings)
    return {
        "tool": "ReverseProxyTLS13Ref Mini",
        "version": VERSION,
        "rules_evaluated": len(RULES),
        "files_scanned": len(files),
        "score": score,
        "grade": grade,
        "total_findings": len(all_findings),
        "findings": all_findings,
    }


def validate_cf_ingress_catchall(config_text: str) -> bool:
    return bool(re.search(r"service\s*:\s*http_status:404", config_text, re.IGNORECASE))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="ReverseProxyTLS13Ref Mini (MIT Zero-Dep CLI)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--scan", type=str)
    parser.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="NONE")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps([
            {"rule_id": r[0], "severity": r[1], "title": r[2], "remediation": r[3]}
            for r in RULES
        ], indent=2))
        return 0
    if args.scan:
        rep = scan_path(Path(args.scan))
        print(json.dumps(rep, indent=2))
        if args.fail_on != "NONE":
            thresh = SEVERITY_ORDER[args.fail_on]
            if any(SEVERITY_ORDER.get(f["severity"], 0) >= thresh for f in rep["findings"]):
                return 2
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
