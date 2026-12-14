#!/usr/bin/env python3
"""RedisValkeyStampedeGuard Mini — 8-Rule Redis/Valkey Cache Stampede & HotKey Validator (MIT)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

RULES = [
    {"rule_id": "RVCM001", "severity": "CRITICAL", "title": "maxmemory unset or 0 (OOM kill risk)"},
    {"rule_id": "RVCM002", "severity": "CRITICAL", "title": "maxmemory-policy set to noeviction on cache tier"},
    {"rule_id": "RVCM003", "severity": "CRITICAL", "title": "Missing auth / protected-mode disabled"},
    {"rule_id": "RVCM004", "severity": "HIGH", "title": "TTL jitter < 10% (synchronized stampede risk)"},
    {"rule_id": "RVCM005", "severity": "HIGH", "title": "Missing singleflight rebuild lock"},
    {"rule_id": "RVCM006", "severity": "HIGH", "title": "Missing negative caching / penetration guard"},
    {"rule_id": "RVCM007", "severity": "HIGH", "title": "Missing client timeout & circuit breaker"},
    {"rule_id": "RVCM008", "severity": "MEDIUM", "title": "Missing lazyfree eviction/expire non-blocking flags"},
]


def simulate_stampede(qps: float, singleflight: bool = True, jitter_pct: float = 15.0) -> dict:
    raw = round(max(1.0, qps * 0.76), 2)
    factor = (0.04 if singleflight else 1.0) * (0.75 if jitter_pct >= 10 else 1.0)
    prot = round(max(1.0, raw * factor), 2)
    return {"qps": qps, "raw_db_qps": raw, "protected_db_qps": prot, "reduction_pct": round((1 - prot / raw) * 100.0, 2)}


def shard_key(key: str, shards: int = 8) -> str:
    slot = int(hashlib.sha256(key.encode("utf-8")).hexdigest(), 16) % max(1, shards)
    return f"{key}#s{slot}"


def audit_text(text: str) -> list[dict]:
    low = text.lower()
    out = []
    if not re.search(r"(?im)^\s*maxmemory\s+[1-9][0-9]*[kmgb]+", text):
        out.append({"rule_id": "RVCM001", "evidence": "maxmemory unset"})
    if "maxmemory-policy noeviction" in low or "maxmemory-policy" not in low:
        out.append({"rule_id": "RVCM002", "evidence": "noeviction policy"})
    if "protected-mode no" in low or not any(k in low for k in ("requirepass", "user ")):
        out.append({"rule_id": "RVCM003", "evidence": "auth or protected-mode weak"})
    m = re.search(r"(?im)^\s*ttl_jitter_pct\s*=\s*([0-9]+)", text)
    if not m or int(m.group(1)) < 10:
        out.append({"rule_id": "RVCM004", "evidence": "ttl_jitter_pct < 10"})
    if "singleflight_lock=true" not in low:
        out.append({"rule_id": "RVCM005", "evidence": "singleflight_lock disabled"})
    m2 = re.search(r"(?im)^\s*negative_cache_ttl_sec\s*=\s*([0-9]+)", text)
    if not m2 or int(m2.group(1)) <= 0:
        out.append({"rule_id": "RVCM006", "evidence": "negative_cache_ttl_sec missing"})
    if "socket_timeout_ms=" not in low or "cb_failure_threshold=" not in low:
        out.append({"rule_id": "RVCM007", "evidence": "timeout or circuit breaker missing"})
    if "lazyfree-lazy-eviction yes" not in low or "lazyfree-lazy-expire yes" not in low:
        out.append({"rule_id": "RVCM008", "evidence": "lazyfree flags missing"})
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="RedisValkeyStampedeGuard Mini (8 Rules)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", help="Redis/Valkey config file")
    p.add_argument("--simulate-stampede", type=float, help="Simulate DB load for given QPS")
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} {r['title']}" for r in RULES))
        return 0
    if args.simulate_stampede is not None:
        print(json.dumps(simulate_stampede(args.simulate_stampede), indent=2))
        return 0
    if args.audit:
        res = audit_text(Path(args.audit).read_text(encoding="utf-8"))
        print(json.dumps({"findings": res, "count": len(res)}, indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
