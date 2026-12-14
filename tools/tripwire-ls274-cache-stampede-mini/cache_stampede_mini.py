#!/usr/bin/env python3
"""CacheStampede Mini (LS-274 Companion) — Open-Source MIT Companion to LS-274 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "XFETCH_PROBABILISTIC_REFRESH": [
        "Optimal-Beta-Early-Refresh",
        0.58,
        196000,
        58.0
    ],
    "SINGLEFLIGHT_MUTEX_COALESCE": [
        "Per-Key-Leader-Lock",
        0.59,
        204000,
        59.0
    ],
    "CDN_STALE_WHILE_REVALIDATE": [
        "Cloudflare-Fastly-SWR-SIE",
        0.57,
        190000,
        57.0
    ],
    "REDIS_CLUSTER_HOTKEY_SHARD": [
        "Salted-Key-Replica-Fanout",
        0.58,
        194000,
        58.0
    ],
    "L1_INMEM_L2_REDIS_TIERED": [
        "Local-TinyLFU-Plus-Redis",
        0.57,
        192000,
        57.0
    ],
    "BLOOM_FILTER_PENETRATION_GUARD": [
        "Null-Cache-Plus-Bloom",
        0.56,
        184000,
        56.0
    ]
}
RULES = [
    ('CACHM001', 'CRITICAL', 'Singleflight Coalescing', 'Collapse concurrent identical cache misses into 1 origin fetch via singleflight/mutex', lambda c: bool(c.get('singleflight_coalescing_on'))),
    ('CACHM002', 'CRITICAL', 'XFetch Early Refresh', 'Use probabilistic XFetch early expiration before TTL=0 on high-QPS keys', lambda c: bool(c.get('xfetch_early_refresh_on'))),
    ('CACHM003', 'CRITICAL', 'TTL Jitter Enforced', 'Add >= 15% randomized jitter to all batch-loaded cache TTLs', lambda c: float(c.get('ttl_jitter_pct', 0)) >= 15.0),
    ('CACHM004', 'CRITICAL', 'Negative Cache / Bloom', 'Cache null/404 misses with short TTL or Bloom filter to prevent cache penetration', lambda c: bool(c.get('penetration_bloom_or_null_cache'))),
    ('CACHM005', 'CRITICAL', 'Hot-Key L1 / Sharding', 'Protect hot keys (>5% traffic) via local L1 LRU/TinyLFU or salted N-shard keys', lambda c: bool(c.get('hotkey_l1_or_sharding_on'))),
    ('CACHM006', 'CRITICAL', 'CDN SWR & Stale-If-Error', 'Serve stale-while-revalidate and stale-if-error at CDN edge during origin spikes', lambda c: bool(c.get('cdn_swr_sie_enabled'))),
    ('CACHM007', 'CRITICAL', 'Safe Eviction Policy', 'Set Redis maxmemory-policy to allkeys-lfu or volatile-lfu (never noeviction for cache)', lambda c: bool(c.get('safe_eviction_policy_lfu'))),
    ('CACHM008', 'CRITICAL', 'Ban KEYS * / FLUSHALL', 'Disable O(N) KEYS *, FLUSHALL, and FLUSHDB via Redis ACL/rename-command in prod', lambda c: bool(c.get('dangerous_redis_cmds_disabled'))),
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
    p = argparse.ArgumentParser(description='CacheStampede Mini (LS-274 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-cache', nargs=4, metavar=('PROFILE', 'PEAK_RPS', 'HOT_KEY_SKEW_PCT', 'ORIGIN_DB_LATENCY_MS'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_cache')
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
