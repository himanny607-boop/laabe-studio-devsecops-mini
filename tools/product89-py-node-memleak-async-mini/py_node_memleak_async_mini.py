#!/usr/bin/env python3
"""Product89 MIT Mini: Python & Node.js Memory Leak & Async Prod Triage Validator (8 Rules)."""
from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path
from typing import Any, Callable


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("RTDM001", "CRITICAL", "V8 max-old-space <= 75% of cgroup limit", lambda c: int(c.get("v8_max_old_space_pct", 100)) <= 75),
    Rule("RTDM002", "CRITICAL", "Event-loop p99 lag <= 50ms", lambda c: int(c.get("event_loop_p99_ms", 999)) <= 50),
    Rule("RTDM003", "CRITICAL", "Node unhandled_rejections == strict", lambda c: str(c.get("unhandled_rejections", "")).lower() == "strict"),
    Rule("RTDM004", "HIGH", "MALLOC_ARENA_MAX <= 2 in Linux containers", lambda c: 1 <= int(c.get("malloc_arena_max", 0)) <= 2),
    Rule("RTDM005", "CRITICAL", "Zero sync blocking calls inside async handlers", lambda c: bool(c.get("zero_sync_in_async"))),
    Rule("RTDM006", "HIGH", "Bounded in-memory caches & async queues", lambda c: bool(c.get("bounded_in_memory_caches"))),
    Rule("RTDM007", "CRITICAL", "CLOSE_WAIT socket count <= 10", lambda c: int(c.get("close_wait_sockets", 999)) <= 10),
    Rule("RTDM008", "CRITICAL", "HTTP keep-alive client pooled & reused", lambda c: bool(c.get("http_client_pooled"))),
]

INCIDENTS: dict[str, dict[str, Any]] = {
    "oomkill-137": {"found": True, "commands": ["dmesg -T | grep -i oom", "cat /sys/fs/cgroup/memory.stat", "node --max-old-space-size=1536 server.js"]},
    "event-loop-stall": {"found": True, "commands": ["PYTHONASYNCIODEBUG=1 python3 app.py", "node --cpu-prof server.js"]},
    "close-wait-leak": {"found": True, "commands": ["ss -tanp | awk '{print $1}' | sort | uniq -c", "lsof -nP -p <PID>"]},
    "slow-rss-creep": {"found": True, "commands": ["python3 -X tracemalloc=25 app.py", "node --heapsnapshot-signal=SIGUSR2 server.js"]},
}


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def triage_incident(slug: str) -> dict[str, Any]:
    return INCIDENTS.get(slug.strip().lower(), {"found": False, "available": sorted(INCIDENTS.keys())})


def is_heap_headroom_safe(heap_mb: int, cgroup_mb: int) -> bool:
    return cgroup_mb > 0 and 0 < heap_mb <= int(cgroup_mb * 0.75)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Product89 MIT Mini: Python/Node.js Memory & Async Triage Validator")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--triage-incident", type=str)
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.triage_incident:
        print(json.dumps(triage_incident(args.triage_incident), indent=2))
        return 0
    if args.audit:
        cfg = json.loads(Path(args.audit).read_text(encoding="utf-8"))
        f = audit_config(cfg)
        print(json.dumps({"findings": f, "score": max(0, 100 - len(f) * 12)}, indent=2))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
