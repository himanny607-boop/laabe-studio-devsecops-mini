#!/usr/bin/env python3
"""RedisValkeyGuard Mini — MIT 8-Rule Offline Redis/Valkey Stampede, HotKey & Eviction Validator.

Open-source companion to LS-168 ($24 Pro Kit at https://laabe-studio.pages.dev/).
Zero third-party dependencies. Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
import json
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
    MiniRule("RVGM001", "CRITICAL", "maxmemory 0 (unbounded) risks Linux OOM-Killer crash", r"^\s*maxmemory\s+0\b", "Cap maxmemory at 70-80% of container RAM."),
    MiniRule("RVGM002", "CRITICAL", "maxmemory-policy noeviction causes write outages on cache nodes", r"^\s*maxmemory-policy\s+noeviction\b", "Use allkeys-lfu or volatile-lru for cache instances."),
    MiniRule("RVGM003", "CRITICAL", "O(N) KEYS command blocks single-threaded event loop", r"(?:\.keys\s*\(\s*['\"][^'\"]*\*|\bKEYS\s+\*)", "Replace KEYS with cursor-based SCAN / HSCAN."),
    MiniRule("RVGM004", "CRITICAL", "FLUSHALL/FLUSHDB or synchronous SAVE invoked in app code", r"(?:\.flush(?:all|db)\s*\(|\.save\s*\(\s*\))", "Disable FLUSH/SAVE and use UNLINK / BGSAVE."),
    MiniRule("RVGM005", "HIGH", "Fixed cache TTL (300/600/3600/86400) without jitter risks stampede", r"(?:setex|expire)\s*\([^,\n]+,\s*(?:300|600|1800|3600|86400)\s*(?:,|\))", "Add random 10-20% TTL jitter or XFetch early refresh."),
    MiniRule("RVGM006", "HIGH", "Unbounded SMEMBERS / HGETALL / LRANGE 0 -1 causes BigKey stalls", r"(?:\.smembers\s*\(|\.hgetall\s*\(|\.lrange\s*\([^,\n]+,\s*0\s*,\s*-1\s*\))", "Paginate collections with HSCAN/SSCAN or bounded LRANGE."),
    MiniRule("RVGM007", "CRITICAL", "protected-mode no or plaintext remote redis:// connection", r"(?:^\s*protected-mode\s+no\b|['\"]redis://(?!localhost|127\.0\.0\.1))", "Keep protected-mode yes and enforce TLS rediss://."),
    MiniRule("RVGM008", "HIGH", "lazyfree-lazy-eviction no causes main-thread pauses on BigKey eviction", r"^\s*lazyfree-lazy-(?:eviction|expire)\s+no\b", "Enable lazyfree-lazy-eviction yes and lazyfree-lazy-expire yes."),
)

SEV_WEIGHT = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6}


def scan_text(content: str, file_label: str = "<stdin>") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        s = line.strip()
        if s.startswith("#") or s.startswith("//") or s.startswith("--"):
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


def estimate_stampede_reduction(concurrent_readers: int, singleflight: bool = True) -> dict[str, Any]:
    if concurrent_readers <= 0:
        raise ValueError("concurrent_readers must be positive")
    protected = 1 if singleflight else max(1, int(concurrent_readers * 0.20))
    reduction = (1.0 - protected / concurrent_readers) * 100.0
    return {
        "concurrent_readers": concurrent_readers,
        "naive_db_queries": concurrent_readers,
        "protected_db_queries": protected,
        "db_burst_reduction_pct": round(reduction, 2),
    }


def compute_score(findings: list[dict[str, Any]]) -> int:
    return max(0, 100 - sum(SEV_WEIGHT.get(f["severity"], 5) for f in findings))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="redis_valkey_guard_mini")
    p.add_argument("target", nargs="?")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--sim-stampede", type=int, metavar="READERS")
    p.add_argument("--fail-on-findings", action="store_true")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2))
        return 0
    if args.sim_stampede is not None:
        print(json.dumps(estimate_stampede_reduction(args.sim_stampede), indent=2))
        return 0
    if not args.target:
        p.print_help()
        return 0

    target = Path(args.target)
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2
    files = [target] if target.is_file() else sorted(f for f in target.rglob("*") if f.is_file() and f.suffix.lower() in {".conf", ".py", ".ts", ".js", ".lua"})
    all_findings: list[dict[str, Any]] = []
    for f in files:
        all_findings.extend(scan_text(f.read_text(encoding="utf-8", errors="replace"), f.name))
    print(json.dumps({"files_scanned": len(files), "score": compute_score(all_findings), "findings": all_findings}, indent=2))
    return 1 if (args.fail_on_findings and all_findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
