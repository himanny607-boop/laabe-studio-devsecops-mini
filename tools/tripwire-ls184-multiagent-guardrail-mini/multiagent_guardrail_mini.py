#!/usr/bin/env python3
"""MultiAgentGuardrail Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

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
    ('MAGM001', 'CRITICAL', 'Unbounded max_iterations / recursion_limit (>50 or disabled)', 'Cap max_iterations / recursion_limit <= 25.', r'"?(?:max_iterations|recursion_limit)"?\s*[:=]\s*(?:null|None|0|-1|[6-9]\d|[1-9]\d{2,})\b'),
    ('MAGM002', 'CRITICAL', 'Tool-call loop detector disabled', 'Enable loop_detection_enabled: true.', r'"?loop_detection_enabled"?\s*[:=]\s*(?:false|False)'),
    ('MAGM003', 'CRITICAL', 'Hard session USD cost cap disabled or exceeds $25', 'Enforce hard_cost_cap_usd <= 5.00 using integer micro_usd ledger.', r'"?hard_cost_cap_usd"?\s*[:=]\s*(?:null|None|0(?:\.0+)?|(?:[3-9]\d|[1-9]\d{2,})(?:\.\d+)?)\b'),
    ('MAGM004', 'CRITICAL', 'Wildcard tool allowlist (*) permits unrestricted tool calls', 'Replace wildcard * with explicit least-privilege allowlist.', r'"?allowed_tools"?\s*[:=]\s*\[\s*["\']\*["\']\s*\]'),
    ('MAGM005', 'CRITICAL', 'Destructive tools lack Human-in-the-Loop (HITL) approval', 'Require signed HITL approval for delete/drop/transfer tools.', r'"?require_hitl_for_destructive"?\s*[:=]\s*(?:false|False)'),
    ('MAGM006', 'CRITICAL', 'MCP tool schema SHA-256 pinning disabled', 'Pin every MCP server tool schema with SHA-256 digest.', r'"?mcp_schema_pinning"?\s*[:=]\s*(?:false|False)'),
    ('MAGM007', 'HIGH', 'Fail-open guardrail mode allows execution on policy engine error', 'Set guardrail_failure_mode = fail_closed.', r'"?guardrail_failure_mode"?\s*[:=]\s*["\']?fail_open["\']?'),
    ('MAGM008', 'HIGH', 'Ping-pong oscillation guard disabled between collaborating agents', 'Enable ping_pong_guard: true to stop A->B->A->B loops.', r'"?ping_pong_guard"?\s*[:=]\s*(?:false|False)'),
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
        "tool": "MultiAgentGuardrail Mini",
        "version": VERSION,
        "rules_evaluated": len(RULES),
        "files_scanned": len(files),
        "score": score,
        "grade": grade,
        "total_findings": len(all_findings),
        "findings": all_findings,
    }


def check_trace_budget(costs_micro_usd: List[int], cap_micro_usd: int) -> Dict[str, Any]:
    spent = 0
    for idx, c in enumerate(costs_micro_usd, start=1):
        if c < 0 or spent + c > cap_micro_usd:
            return {"status": "BLOCKED", "blocked_step": idx, "spent_micro_usd": spent}
        spent += c
    return {"status": "PASS", "blocked_step": None, "spent_micro_usd": spent}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="MultiAgentGuardrail Mini (MIT Zero-Dep CLI)")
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
