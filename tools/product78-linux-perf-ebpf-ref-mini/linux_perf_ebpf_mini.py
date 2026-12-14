#!/usr/bin/env python3
"""LinuxPerfEBPFRef Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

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
    ('LNXM001', 'CRITICAL', 'TCP SYN cookies disabled (tcp_syncookies = 0)', 'Set net.ipv4.tcp_syncookies = 1.', 'net\\.ipv4\\.tcp_syncookies\\s*=\\s*0\\b'),
    ('LNXM002', 'CRITICAL', 'Low net.core.somaxconn (<=128) causes ListenDrops', 'Set net.core.somaxconn = 4096.', 'net\\.core\\.somaxconn\\s*=\\s*(?:[1-9]\\d?|1[01]\\d|12[0-8])\\b'),
    ('LNXM003', 'CRITICAL', 'Unprivileged eBPF enabled (unprivileged_bpf_disabled = 0)', 'Set kernel.unprivileged_bpf_disabled = 1.', 'kernel\\.unprivileged_bpf_disabled\\s*=\\s*0\\b'),
    ('LNXM004', 'CRITICAL', 'High vm.swappiness (>=60) degrades P99 tail latency', 'Set vm.swappiness = 1.', 'vm\\.swappiness\\s*=\\s*(?:[6-9]\\d|100)\\b'),
    ('LNXM005', 'CRITICAL', 'Kernel pointers exposed (kptr_restrict = 0)', 'Set kernel.kptr_restrict = 2.', 'kernel\\.kptr_restrict\\s*=\\s*0\\b'),
    ('LNXM006', 'HIGH', 'Legacy tcp_congestion_control = reno', 'Use net.core.default_qdisc=fq and bbr.', 'net\\.ipv4\\.tcp_congestion_control\\s*=\\s*reno\\b'),
    ('LNXM007', 'HIGH', 'tcp_slow_start_after_idle = 1 throttles keep-alive pools', 'Set net.ipv4.tcp_slow_start_after_idle = 0.', 'net\\.ipv4\\.tcp_slow_start_after_idle\\s*=\\s*1\\b'),
    ('LNXM008', 'HIGH', 'Transparent HugePages set to always', 'Set transparent_hugepage=madvise or never.', 'transparent_hugepage\\s*=\\s*always\\b'),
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


def check_bbr_posture(qdisc: str, cc: str) -> Dict[str, Any]:
    optimal = qdisc.strip().lower() == "fq" and cc.strip().lower() == "bbr"
    return {"qdisc": qdisc, "congestion_control": cc, "bbr_optimal": optimal}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="LinuxPerfEBPFRef Mini — Zero-Dep MIT Offline Validator")
    parser.add_argument("--scan", type=str, help="File or directory to scan")
    parser.add_argument("--fail-on", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    parser.add_argument("--list-rules", action="store_true", help="List all 8 core rules")
    parser.add_argument("--check-bbr", nargs=2, metavar=("QDISC", "CC"), default=None, help="Verify fq + bbr sysctl pair")
    parser.add_argument("--version", action="version", version=f"LinuxPerfEBPFRef Mini {VERSION}")
    args = parser.parse_args(argv)

    if args.list_rules:
        for r in RULES:
            print(f"{r[0]} [{r[1]}] {r[2]} — {r[3]}")
        return 0

    if args.check_bbr:
        res = check_bbr_posture(args.check_bbr[0], args.check_bbr[1])
        print(json.dumps(res, indent=2))
        return 0 if res["bbr_optimal"] else 1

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
        "tool": "LinuxPerfEBPFRef Mini",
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
