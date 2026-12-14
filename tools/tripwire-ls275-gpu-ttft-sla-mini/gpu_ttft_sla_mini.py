#!/usr/bin/env python3
"""GpuTtftSla Mini (LS-275 Companion) — Open-Source MIT Companion to LS-275 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "VLLM_PAGED_ATTN_CONTINUOUS": [
        "vLLM-PagedAttn-ContinuousBatch",
        0.58,
        202000,
        58.0
    ],
    "TRT_LLM_FP8_TENSOR_PARALLEL": [
        "TensorRT-LLM-FP8-TP4",
        0.59,
        210000,
        59.0
    ],
    "DISAGGREGATED_PREFILL_DECODE": [
        "Mooncake-Split-Prefill-Decode",
        0.6,
        224000,
        60.0
    ],
    "PREFIX_CACHE_KV_REUSE_POOL": [
        "RadixAttn-SystemPrompt-Reuse",
        0.57,
        194000,
        57.0
    ],
    "H100_NVLINK_8X_SGLANG_CLUSTER": [
        "SGLang-8xH100-NVLink",
        0.59,
        216000,
        59.0
    ],
    "AUTOSCALE_WARM_STANDBY_H200": [
        "Preloaded-Weights-WarmPool",
        0.56,
        188000,
        56.0
    ]
}
RULES = [
    ('GPUSM001', 'CRITICAL', 'TTFT p99 SLA Bound', 'Enforce Time-To-First-Token (TTFT) p99 <= 500ms for interactive endpoints', lambda c: 0 < float(c.get('ttft_p99_ms', 999999)) <= 500.0),
    ('GPUSM002', 'CRITICAL', 'Continuous Batching On', 'Use iteration-level continuous batching (vLLM/TRT-LLM/SGLang) instead of static batching', lambda c: bool(c.get('continuous_batching_enabled'))),
    ('GPUSM003', 'CRITICAL', 'PagedAttention KV Guard', 'Enable PagedAttention / blocked KV-cache with >= 15% VRAM headroom against OOM', lambda c: bool(c.get('paged_attention_enabled')) and float(c.get('kv_vram_headroom_pct', 0)) >= 15.0),
    ('GPUSM004', 'CRITICAL', 'Queue-Depth Autoscale', 'Autoscale GPU replicas on KV-cache usage & waiting-request queue depth (not CPU%)', lambda c: bool(c.get('queue_kv_autoscale_armed'))),
    ('GPUSM005', 'CRITICAL', 'Warm Pool Cold-Start Shield', 'Keep min >= 1 warm pre-loaded model replica or local NVMe weight cache', lambda c: bool(c.get('warm_weight_cache_enabled'))),
    ('GPUSM006', 'CRITICAL', 'ITL / TPOT Streaming SLA', 'Keep Inter-Token Latency (ITL/TPOT) p95 <= 40ms for smooth streaming UX', lambda c: 0 < float(c.get('itl_p95_ms', 999999)) <= 40.0),
    ('GPUSM007', 'CRITICAL', 'Token Admission Rate-Limit', 'Enforce max input+output token cap and per-tenant TPM admission control', lambda c: bool(c.get('token_admission_cap_on'))),
    ('GPUSM008', 'CRITICAL', 'GPU Xid & ECC Auto-Cordon', 'Monitor NVIDIA Xid errors and uncorrectable ECC pages with automatic node drain', lambda c: bool(c.get('gpu_xid_ecc_autocordon'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(1.0, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='GpuTtftSla Mini (LS-275 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-gpu-sla', nargs=4, metavar=('PROFILE', 'PEAK_TOKENS_PER_SEC', 'TARGET_TTFT_MS', 'GPU_UTIL_PCT'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_gpu_sla')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
