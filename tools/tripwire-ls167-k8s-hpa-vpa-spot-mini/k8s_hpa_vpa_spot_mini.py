#!/usr/bin/env python3
"""K8sHPAVPASpot Mini — MIT 8-Rule Offline Kubernetes HPA/VPA FinOps & Spot Failover Validator.

Open-source companion to LS-167 ($29 Pro Kit at https://laabe-studio.pages.dev/).
Zero third-party dependencies. Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    pattern: str
    remediation: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("K8FM001", "CRITICAL", "HPA minReplicas set to 1 creates single point of failure", r"^\s*minReplicas\s*:\s*1\b", "Raise minReplicas to >= 2 for HA resilience."),
    MiniRule("K8FM002", "CRITICAL", "Deadlocking PodDisruptionBudget (maxUnavailable: 0 or minAvailable: 100%)", r"(?:maxUnavailable\s*:\s*0\b|minAvailable\s*:\s*['\"]?100%)", "Set maxUnavailable: 1 or minAvailable: 50% so Spot drains succeed."),
    MiniRule("K8FM003", "CRITICAL", "VPA updateMode Auto/Recreate risks HPA oscillation collision", r"updateMode\s*:\s*['\"]?(?:Auto|Recreate)['\"]?", "Run VPA in updateMode: Off alongside CPU/Memory HPAs."),
    MiniRule("K8FM004", "HIGH", "Hard Spot-only nodeSelector without On-Demand fallback", r"capacity-type\s*:\s*spot\b", "Use preferredDuringScheduling weights or Karpenter capacity-type: [spot, on-demand]."),
    MiniRule("K8FM005", "HIGH", "Mutable :latest tag or imagePullPolicy: Always slows Spot cold starts", r"(?:image\s*:\s*\S+:latest\b|imagePullPolicy\s*:\s*Always\b)", "Pin immutable image tags with imagePullPolicy: IfNotPresent."),
    MiniRule("K8FM006", "MEDIUM", "Unbounded emptyDir: {} risks disk-pressure eviction storms", r"emptyDir\s*:\s*\{\s*\}", "Always configure emptyDir.sizeLimit (e.g., 512Mi)."),
    MiniRule("K8FM007", "MEDIUM", "hostNetwork: true prevents dense Spot bin-packing", r"^\s*hostNetwork\s*:\s*true\b", "Avoid hostNetwork on application Deployments."),
    MiniRule("K8FM008", "MEDIUM", "Service type: LoadBalancer creates per-service cloud LB spend", r"^\s*type\s*:\s*LoadBalancer\b", "Consolidate HTTP/S services behind a shared Ingress or Gateway."),
)

SEV_WEIGHT = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6}


def scan_yaml(content: str, file_label: str = "<stdin>") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        s = line.strip()
        if s.startswith("#"):
            continue
        for r in RULES:
            if re.search(r.pattern, line, re.IGNORECASE):
                findings.append({
                    "rule_id": r.rule_id,
                    "severity": r.severity,
                    "title": r.title,
                    "file": file_label,
                    "line": idx,
                    "remediation": r.remediation,
                })
    return findings


def estimate_spot_mix(replicas: int, ondemand_ratio: float = 0.25, spot_discount: float = 0.65) -> dict[str, Any]:
    if replicas < 2:
        raise ValueError("replicas must be >= 2")
    if not (0.1 <= ondemand_ratio <= 1.0) or not (0.1 <= spot_discount <= 0.9):
        raise ValueError("invalid ratio or discount")
    od = min(replicas, max(2, math.ceil(replicas * ondemand_ratio)))
    sp = replicas - od
    eff_save = (sp / replicas) * spot_discount * 100.0
    return {
        "total_replicas": replicas,
        "ondemand_baseline": od,
        "spot_elastic": sp,
        "effective_discount_pct": round(eff_save, 1),
        "spot_reclamation_safe": od >= 2,
    }


def compute_score(findings: list[dict[str, Any]]) -> int:
    return max(0, 100 - sum(SEV_WEIGHT.get(f["severity"], 5) for f in findings))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="k8s_hpa_vpa_spot_mini")
    p.add_argument("target", nargs="?")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--spot-mix", type=int, metavar="REPLICAS")
    p.add_argument("--fail-on-findings", action="store_true")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2))
        return 0
    if args.spot_mix is not None:
        print(json.dumps(estimate_spot_mix(args.spot_mix), indent=2))
        return 0
    if not args.target:
        p.print_help()
        return 0

    target = Path(args.target)
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2
    files = [target] if target.is_file() else sorted(f for f in target.rglob("*") if f.is_file() and f.suffix.lower() in {".yaml", ".yml"})
    all_findings: list[dict[str, Any]] = []
    for f in files:
        all_findings.extend(scan_yaml(f.read_text(encoding="utf-8", errors="replace"), f.name))
    print(json.dumps({"files_scanned": len(files), "score": compute_score(all_findings), "findings": all_findings}, indent=2))
    return 1 if (args.fail_on_findings and all_findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
