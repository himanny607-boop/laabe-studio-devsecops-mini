#!/usr/bin/env python3
"""K8sFinOpsEviction Mini (MIT Open-Source Companion for LS-173 $24)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

VERSION = "1.0.0"


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    pattern: str


RULES: tuple[Rule, ...] = (
    Rule("KFGM001", "HIGH", "Empty container resources: {}", r"(?i)\bresources\s*:\s*\{\s*\}"),
    Rule("KFGM002", "HIGH", "Legacy gp2 storageClass used instead of gp3", r"(?i)\b(?:storageClassName|type)\s*:\s*['\"]?gp2['\"]?\b"),
    Rule("KFGM003", "HIGH", "HPA minReplicas: 1 risks single-point-of-failure", r"(?i)\bminReplicas\s*:\s*1\b"),
    Rule("KFGM004", "HIGH", "HPA scaleDown stabilizationWindowSeconds: 0 causes flapping", r"(?i)\bstabilizationWindowSeconds\s*:\s*0\b"),
    Rule("KFGM005", "HIGH", "VPA updateMode: Auto can evict pods unexpectedly", r"(?i)\bupdateMode\s*:\s*['\"]?Auto['\"]?\b"),
    Rule("KFGM006", "HIGH", "Short terminationGracePeriodSeconds (<30s) on Spot nodes", r"(?i)\bterminationGracePeriodSeconds\s*:\s*(?:[0-9]|[12][0-9])\b"),
    Rule("KFGM007", "HIGH", "PDB minAvailable: 0 provides zero disruption protection", r"(?i)\bminAvailable\s*:\s*['\"]?0%?['\"]?\b"),
    Rule("KFGM008", "MEDIUM", "Karpenter consolidationPolicy: Never leaks idle nodes", r"(?i)\bconsolidationPolicy\s*:\s*['\"]?Never['\"]?\b"),
)


def scan_text(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in RULES:
        for m in re.finditer(r.pattern, text, re.MULTILINE):
            out.append({"rule_id": r.rule_id, "severity": r.severity, "title": r.title, "line": text.count("\n", 0, m.start()) + 1})
    return out


def rightsize_mini(p95_cpu_m: int, p95_mem_mi: int, replicas: int) -> dict[str, int]:
    if p95_cpu_m <= 0 or p95_mem_mi <= 0 or replicas < 1:
        raise ValueError("Positive inputs required")
    return {
        "cpu_request_m": max(100, int(math.ceil(p95_cpu_m * 1.2 / 50.0) * 50)),
        "mem_request_mi": max(128, int(math.ceil(p95_mem_mi * 1.25 / 64.0) * 64)),
        "hpa_min_replicas": max(2, replicas),
        "termination_grace_sec": 90,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="K8sFinOpsEviction Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--scan", type=str)
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)
    if args.list_rules:
        if args.as_json:
            print(json.dumps([dataclasses.asdict(r) for r in RULES], indent=2))
        else:
            for r in RULES:
                print(f"{r.rule_id} [{r.severity}] {r.title}")
        return 0
    if args.scan:
        findings = scan_text(Path(args.scan).read_text(encoding="utf-8", errors="ignore"))
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
        return 0 if not findings else 1
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
