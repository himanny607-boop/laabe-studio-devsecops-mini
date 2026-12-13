#!/usr/bin/env python3
"""APIP99Latency Mini — MIT Open-Source Companion for Product69 ($9).

Zero-dependency offline API rate-limit, multi-tier cache & P99 tail latency
simulator with 8 core architecture red-flag checks (APIM001-APIM008).
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"


@dataclasses.dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    remediation: str


RULES: Tuple[MiniRule, ...] = (
    MiniRule("APIM001", "high", "Excessive HTTP 429 throttling (>5% rejected)",
             "Raise rate-limit ceiling or offload GET traffic to CDN/L2 cache."),
    MiniRule("APIM002", "high", "Low multi-tier cache hit ratio (<50%)",
             "Enable CDN s-maxage and L2 Redis read-through caching."),
    MiniRule("APIM003", "critical", "Origin worker utilization >= 80% saturation",
             "Scale workers, add caching, or shed non-critical load."),
    MiniRule("APIM004", "high", "High downstream fan-out (>=6 hops) amplifying P99",
             "Batch RPCs or parallelize independent fetches to <=4 hops."),
    MiniRule("APIM005", "high", "TTL jitter disabled (synchronized expiry wave)",
             "Apply +/-15% uniform TTL jitter across cache writes."),
    MiniRule("APIM006", "high", "Singleflight coalescing disabled (stampede risk)",
             "Deduplicate concurrent misses with in-process singleflight."),
    MiniRule("APIM007", "critical", "Projected P99 breaches target SLO",
             "Combine multi-tier caching, fan-out reduction, and worker headroom."),
    MiniRule("APIM008", "medium", "Severe origin P99/P50 dispersion (>=6x)",
             "Eliminate N+1 queries and add composite covering indexes."),
)


def simulate_p99(
    peak_rps: float = 1200.0,
    rate_limit_rps: float = 1500.0,
    cdn_hit_pct: float = 35.0,
    l2_hit_pct: float = 55.0,
    origin_p50_ms: float = 28.0,
    origin_p99_ms: float = 140.0,
    fanout_calls: int = 3,
    workers: int = 64,
    ttl_jitter: bool = True,
    singleflight: bool = True,
    slo_p99_ms: float = 200.0,
) -> Dict[str, Any]:
    if peak_rps <= 0 or rate_limit_rps <= 0 or workers <= 0 or fanout_calls <= 0:
        raise ValueError("peak_rps, rate_limit_rps, workers, fanout_calls must be positive")
    if origin_p50_ms <= 0 or origin_p99_ms < origin_p50_ms:
        raise ValueError("origin_p99_ms must be >= origin_p50_ms > 0")
    if not (0 <= cdn_hit_pct <= 99) or not (0 <= l2_hit_pct <= 99):
        raise ValueError("cache hit percentages must be in [0, 99]")

    admitted = min(peak_rps, rate_limit_rps)
    rej_pct = (max(0.0, peak_rps - rate_limit_rps) / peak_rps) * 100.0
    origin_rps = admitted * (1.0 - cdn_hit_pct / 100.0) * (1.0 - l2_hit_pct / 100.0)
    cache_hit_pct = (1.0 - origin_rps / admitted) * 100.0

    cap_rps = workers / max(0.001, origin_p50_ms / 1000.0)
    util = origin_rps / cap_rps
    rho = min(0.985, util)
    queue_ms = (origin_p50_ms * (rho ** 2) / max(0.015, 1.0 - rho)) * (1.0 if singleflight else 1.45)
    if util >= 1.0:
        queue_ms += (util - 1.0) * 600.0

    fan_mult = 1.0 + 0.18 * math.log(max(1, fanout_calls)) * max(1, fanout_calls - 1) ** 0.35
    stampede_mult = 1.0 if (ttl_jitter and singleflight) else (1.35 if (ttl_jitter or singleflight) else 1.85)
    p99 = (origin_p99_ms * fan_mult + queue_ms * 2.1) * stampede_mult
    if cache_hit_pct >= 90.0:
        p99 *= 0.65
    elif cache_hit_pct >= 75.0:
        p99 *= 0.82

    flags: List[str] = []
    if rej_pct > 5.0:
        flags.append("APIM001")
    if cache_hit_pct < 50.0:
        flags.append("APIM002")
    if util >= 0.80:
        flags.append("APIM003")
    if fanout_calls >= 6:
        flags.append("APIM004")
    if not ttl_jitter:
        flags.append("APIM005")
    if not singleflight:
        flags.append("APIM006")
    if p99 > slo_p99_ms:
        flags.append("APIM007")
    if origin_p99_ms / origin_p50_ms >= 6.0:
        flags.append("APIM008")

    return {
        "origin_rps": round(origin_rps, 2),
        "cache_hit_pct": round(cache_hit_pct, 2),
        "worker_utilization_pct": round(util * 100.0, 2),
        "rejected_429_pct": round(rej_pct, 2),
        "projected_p99_ms": round(p99, 2),
        "slo_pass": p99 <= slo_p99_ms,
        "flags": flags,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="api_p99_latency_mini")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--peak-rps", type=float, default=1200.0)
    parser.add_argument("--rate-limit-rps", type=float, default=1500.0)
    parser.add_argument("--cdn-hit", type=float, default=35.0)
    parser.add_argument("--l2-hit", type=float, default=55.0)
    parser.add_argument("--fanout", type=int, default=3)
    args = parser.parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity:8s}] {r.title}")
        return 0
    res = simulate_p99(
        peak_rps=args.peak_rps,
        rate_limit_rps=args.rate_limit_rps,
        cdn_hit_pct=args.cdn_hit,
        l2_hit_pct=args.l2_hit,
        fanout_calls=args.fanout,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["slo_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
