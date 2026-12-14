#!/usr/bin/env python3
"""LS-238 MIT Mini — Cloud GPU LLM Training & Inference Idle Burn Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[float, float]] = {
    "AWS_P5_8XH100": (98.32, 39.30),
    "AWS_P4D_8XA100": (32.77, 13.10),
    "AWS_G5_1XA10G": (1.01, 0.42),
    "GCP_A3_8XH100_MEGA": (88.49, 35.40),
    "RUNPOD_H100_SXM": (2.99, 2.19),
    "RUNPOD_A100_80G": (1.64, 1.15),
    "LAMBDA_8XH100_CLUSTER": (23.92, 19.10),
    "COREWEAVE_B200_HGX": (124.00, 74.00),
    "MODAL_SERVERLESS_L4": (0.80, 0.64),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("GPUBM001", "CRITICAL", "Idle dev pods auto-hibernate <= 15m under 5% GPU util", lambda c: int(c.get("idle_autostop_minutes_max", 999)) <= 15),
    Rule("GPUBM002", "CRITICAL", "Spot/Preemptible training checkpoints <= 15m interval", lambda c: int(c.get("checkpoint_interval_minutes_max", 999)) <= 15),
    Rule("GPUBM003", "CRITICAL", "Low-traffic inference endpoints scale to zero", lambda c: bool(c.get("inference_scale_to_zero_enabled"))),
    Rule("GPUBM004", "CRITICAL", "FP8/BF16 TensorCore & FlashAttention enabled", lambda c: bool(c.get("fp8_bf16_flash_attn_enabled"))),
    Rule("GPUBM005", "CRITICAL", "vLLM/SGLang continuous batching active", lambda c: bool(c.get("continuous_batching_enabled"))),
    Rule("GPUBM006", "HIGH", "Average SM GPU utilization >= 65%", lambda c: float(c.get("avg_gpu_utilization_pct", 0.0)) >= 65.0),
    Rule("GPUBM007", "HIGH", "Detached GPU NVMe/EBS volumes reaped > 7 days", lambda c: bool(c.get("orphan_gpu_volumes_reaped"))),
    Rule("GPUBM008", "HIGH", "SHA-256 tamper seal on monthly GPU FinOps report", lambda c: bool(c.get("gpu_finops_sha256_sealed"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_burn(profile: str, nodes: float, hours_mo: float, idle_pct: float, spot_share_pct: float = 50.0) -> dict[str, Any]:
    od, sp = PROFILES.get(profile.upper(), (2.99, 2.19))
    nd = max(1.0, float(nodes))
    hr = max(1.0, float(hours_mo))
    idl = min(95.0, max(0.0, float(idle_pct))) / 100.0
    sps = min(100.0, max(0.0, float(spot_share_pct))) / 100.0
    cur = nd * hr * od
    blended = od * (1.0 - sps) + sp * sps
    opt = nd * hr * (1.0 - idl * 0.85) * blended
    sav = max(0.0, cur - opt)
    sha = hashlib.sha256(f"{profile.upper()}:{nd:.1f}:{hr:.1f}:{sav:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "current_monthly_usd": round(cur, 2),
        "idle_burn_waste_usd": round(cur * idl, 2),
        "monthly_savings_usd": round(sav, 2),
        "annual_savings_usd": round(sav * 12.0, 2),
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-238 MIT Mini — Cloud GPU Idle Burn Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-burn", nargs=4, metavar=("PROFILE", "NODES", "HOURS", "IDLE_PCT"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.analyze_burn:
        pr, n, h, i = args.analyze_burn
        print(json.dumps(analyze_burn(pr, float(n), float(h), float(i)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
