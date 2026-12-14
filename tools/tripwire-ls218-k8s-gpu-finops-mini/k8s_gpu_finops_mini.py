#!/usr/bin/env python3
"""FinOps Kubernetes GPU Idle Waste & Spot Autoscale Mini (MIT · LS-218 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES: list[dict[str, str]] = [
    {"rule_id": "GPUM001", "severity": "CRITICAL", "title": "Idle GPU reclaim policy (<= 30m at < 5% SM util) active"},
    {"rule_id": "GPUM002", "severity": "CRITICAL", "title": "Spot termination handler with 120s graceful drain enabled"},
    {"rule_id": "GPUM003", "severity": "HIGH", "title": "NVIDIA MIG or time-slicing enabled for sub-10GB inference"},
    {"rule_id": "GPUM004", "severity": "CRITICAL", "title": "GPU requests == limits & namespace ResourceQuota enforced"},
    {"rule_id": "GPUM005", "severity": "HIGH", "title": "Scale-to-zero enabled for non-prod/burst GPU NodePools"},
    {"rule_id": "GPUM006", "severity": "CRITICAL", "title": "Training checkpoint interval <= 15 minutes"},
    {"rule_id": "GPUM007", "severity": "HIGH", "title": "Dedicated GPU node taints block non-GPU pods"},
    {"rule_id": "GPUM008", "severity": "CRITICAL", "title": "GPU spend circuit-breaker & Xid auto-drain active"},
]


def is_spot_eviction_safe(notice_sec: int, flush_sec: int, ckpt_min: float, pools: int) -> bool:
    return flush_sec <= notice_sec - 20 and ckpt_min <= 15.0 and pools >= 3


def monthly_idle_waste(gpu_count: int, hourly_usd: float, util_pct: float) -> float:
    idle = max(0.0, min(1.0, (100.0 - util_pct) / 100.0))
    return round(max(0, gpu_count) * max(0.0, hourly_usd) * 730.0 * idle, 2)


def audit_gpu_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not cfg.get("idle_reclaim", False) or float(cfg.get("idle_reclaim_min", 999)) > 30:
        out.append(RULES[0])
    if not cfg.get("spot_drain_handler", False):
        out.append(RULES[1])
    if not cfg.get("mig_slicing", False):
        out.append(RULES[2])
    if not cfg.get("gpu_quota_limits", False):
        out.append(RULES[3])
    if not cfg.get("scale_to_zero", False):
        out.append(RULES[4])
    if float(cfg.get("checkpoint_min", 999)) > 15:
        out.append(RULES[5])
    if not cfg.get("gpu_taints", False):
        out.append(RULES[6])
    if not cfg.get("budget_breaker_and_xid_drain", False):
        out.append(RULES[7])
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="K8s GPU FinOps Idle Waste & Spot Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-spot", nargs=4, metavar=("NOTICE_SEC", "FLUSH_SEC", "CKPT_MIN", "POOLS"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_spot:
        n, fl, ck, pl = int(args.check_spot[0]), int(args.check_spot[1]), float(args.check_spot[2]), int(args.check_spot[3])
        ok = is_spot_eviction_safe(n, fl, ck, pl)
        print(json.dumps({"spot_safe": ok, "notice_sec": n, "flush_sec": fl, "ckpt_min": ck, "pools": pl}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_gpu_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
