#!/usr/bin/env python3
"""OTelTailSampling Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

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
    ('OTLM001', 'CRITICAL', '100% always_on head sampling floods ingest bill', 'Use parentbased_traceidratio + Collector tail_sampling.', '(?:OTEL_TRACES_SAMPLER\\s*=\\s*always_on|sampling_percentage\\s*[:=]\\s*100\\b)'),
    ('OTLM002', 'CRITICAL', 'Tail sampling processor disabled', 'Enable tail_sampling_enabled: true.', 'tail_sampling_enabled\\s*[:=]\\s*(?:false|False|0)\\b'),
    ('OTLM003', 'CRITICAL', 'High-cardinality user_id / request_id in metric labels', 'Strip user_id/request_id/uuid from metric labels.', 'metric_labels\\s*[:=].*(?:user_id|request_id|uuid)'),
    ('OTLM004', 'CRITICAL', 'Collector memory_limiter processor disabled', 'Enable memory_limiter_enabled: true.', 'memory_limiter_enabled\\s*[:=]\\s*(?:false|False|0)\\b'),
    ('OTLM005', 'CRITICAL', 'Plaintext OTLP export (insecure: true)', 'Set insecure: false with TLS 1.3.', 'insecure\\s*[:=]\\s*(?:true|True)\\b'),
    ('OTLM006', 'HIGH', 'OTLP compression disabled (compression: none)', 'Set compression: zstd or gzip.', 'compression\\s*[:=]\\s*[\\"\']?none[\\"\']?\\b'),
    ('OTLM007', 'HIGH', 'Healthcheck spans not filtered before export', 'Set drop_healthcheck_spans: true.', 'drop_healthcheck_spans\\s*[:=]\\s*(?:false|False|0)\\b'),
    ('OTLM008', 'HIGH', 'Raw URL http.url used as metric dimension', 'Normalize to http.route templates.', 'metric_labels\\s*[:=].*http\\.url'),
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


def estimate_cost_drop(spans_per_sec: float, baseline_keep: float = 0.05) -> Dict[str, Any]:
    raw_gb = (spans_per_sec * 30 * 86400 * 850) / (1024 ** 3)
    kept_frac = 0.05 + (0.75 * baseline_keep)
    after_gb = raw_gb * kept_frac
    drop_pct = round(((raw_gb - after_gb) / raw_gb) * 100.0, 2)
    return {"raw_gb": round(raw_gb, 2), "after_gb": round(after_gb, 2), "cost_drop_pct": drop_pct, "meets_70pct": drop_pct >= 70.0}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="OTelTailSampling Mini — Zero-Dep MIT Offline Validator")
    parser.add_argument("--scan", type=str, help="File or directory to scan")
    parser.add_argument("--fail-on", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    parser.add_argument("--list-rules", action="store_true", help="List all 8 core rules")
    parser.add_argument("--simulate-cost", type=float, default=None, help="Estimate monthly OTLP cost drop for spans/sec")
    parser.add_argument("--version", action="version", version=f"OTelTailSampling Mini {VERSION}")
    args = parser.parse_args(argv)

    if args.list_rules:
        for r in RULES:
            print(f"{r[0]} [{r[1]}] {r[2]} — {r[3]}")
        return 0

    if args.simulate_cost is not None:
        print(json.dumps(estimate_cost_drop(args.simulate_cost), indent=2))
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
        "tool": "OTelTailSampling Mini",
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
