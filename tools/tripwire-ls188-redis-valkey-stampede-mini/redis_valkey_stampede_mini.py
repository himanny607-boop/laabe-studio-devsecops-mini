#!/usr/bin/env python3
"""RedisValkeyStampede Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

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
    ('RVSM001', 'CRITICAL', 'Unbounded maxmemory 0 risks OOM-Killer crash', 'Set maxmemory to ~72% of container RAM.', '(?:^|\\s)maxmemory\\s+0\\b'),
    ('RVSM002', 'CRITICAL', 'noeviction policy causes write failures on cache tier', 'Use allkeys-lfu or allkeys-lru.', 'maxmemory-policy\\s+noeviction\\b'),
    ('RVSM003', 'CRITICAL', 'Stampede protection (Singleflight/XFetch) disabled', 'Enable stampede_protection: singleflight_xfetch.', 'stampede_protection\\s*[:=]\\s*(?:false|False|0)\\b'),
    ('RVSM004', 'CRITICAL', 'protected-mode disabled or public bind 0.0.0.0', 'Keep protected-mode yes and bind private interface.', '(?:protected-mode\\s+no\\b|bind\\s+0\\.0\\.0\\.0\\b)'),
    ('RVSM005', 'CRITICAL', 'Default user nopass enabled', 'Disable nopass and enforce ACL.', 'user\\s+default[^\\n]*nopass'),
    ('RVSM006', 'HIGH', 'Zero TTL jitter risks synchronized cache avalanche', 'Apply ttl_jitter_pct >= 10.', 'ttl_jitter_pct\\s*[:=]\\s*0\\b'),
    ('RVSM007', 'HIGH', 'lazyfree eviction disabled causes big-key P99 spikes', 'Enable lazyfree-lazy-eviction yes.', 'lazyfree-lazy-eviction\\s+no\\b'),
    ('RVSM008', 'HIGH', 'Plaintext TLS disabled (tls-port 0)', 'Enable tls-port 6379 with TLS 1.3.', 'tls-port\\s+0\\b'),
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


def recommend_maxmemory(ram_mb: int) -> Dict[str, Any]:
    safe_mb = int(max(128, ram_mb) * 0.72)
    return {"ram_mb": ram_mb, "recommended_maxmemory_mb": safe_mb, "policy": "allkeys-lfu"}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="RedisValkeyStampede Mini — Zero-Dep MIT Offline Validator")
    parser.add_argument("--scan", type=str, help="File or directory to scan")
    parser.add_argument("--fail-on", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    parser.add_argument("--list-rules", action="store_true", help="List all 8 core rules")
    parser.add_argument("--calc-maxmemory", type=int, default=None, help="Recommend safe maxmemory MB for host RAM MB")
    parser.add_argument("--version", action="version", version=f"RedisValkeyStampede Mini {VERSION}")
    args = parser.parse_args(argv)

    if args.list_rules:
        for r in RULES:
            print(f"{r[0]} [{r[1]}] {r[2]} — {r[3]}")
        return 0

    if args.calc_maxmemory is not None:
        print(json.dumps(recommend_maxmemory(args.calc_maxmemory), indent=2))
        return 0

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
        "tool": "RedisValkeyStampede Mini",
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
