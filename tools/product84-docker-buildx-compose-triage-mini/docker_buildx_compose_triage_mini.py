#!/usr/bin/env python3
"""Docker Buildx, Compose & OOM Prod Triage Mini (MIT · 8 Core Rules · Product84 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "DKTM001", "severity": "CRITICAL", "title": "Container memory limit missing or unbounded"},
    {"rule_id": "DKTM002", "severity": "CRITICAL", "title": "Container running as root (UID 0)"},
    {"rule_id": "DKTM003", "severity": "CRITICAL", "title": "Privileged mode or docker.sock mount enabled"},
    {"rule_id": "DKTM004", "severity": "HIGH", "title": "PID 1 init (tini) disabled (zombie & SIGTERM risk)"},
    {"rule_id": "DKTM005", "severity": "HIGH", "title": "Log rotation max-size cap missing"},
    {"rule_id": "DKTM006", "severity": "HIGH", "title": "Healthcheck missing"},
    {"rule_id": "DKTM007", "severity": "HIGH", "title": "cap_drop ALL / no-new-privileges missing"},
    {"rule_id": "DKTM008", "severity": "HIGH", "title": "Read-only rootfs disabled"},
]

EXIT_TRIAGE = {
    137: "SIGKILL / cgroup OOMKill — inspect docker inspect .State.OOMKilled & dmesg",
    139: "SIGSEGV — native crash or ABI mismatch",
    143: "SIGTERM — graceful stop received",
    126: "Cannot execute entrypoint (missing +x or noexec mount)",
    127: "Command not found (CRLF or musl/glibc mismatch)",
}


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if int(cfg.get("memory_limit_mb", 0)) <= 0:
        out.append(RULES[0])
    if int(cfg.get("run_as_uid", 0)) == 0:
        out.append(RULES[1])
    if bool(cfg.get("privileged", False)) or bool(cfg.get("mount_docker_sock", False)):
        out.append(RULES[2])
    if not bool(cfg.get("init_tini", False)):
        out.append(RULES[3])
    if int(cfg.get("log_max_size_mb", 0)) <= 0:
        out.append(RULES[4])
    if not bool(cfg.get("healthcheck_enabled", False)):
        out.append(RULES[5])
    if not bool(cfg.get("cap_drop_all", False)):
        out.append(RULES[6])
    if not bool(cfg.get("read_only_rootfs", False)):
        out.append(RULES[7])
    return out


def triage_exit(code: int) -> str:
    return EXIT_TRIAGE.get(code, f"Exit {code}: inspect docker logs & docker inspect .State")


def heap_budget_mb(container_mem_mb: int) -> int:
    return max(64, int(container_mem_mb * 0.75))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Docker Buildx & OOM Triage Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--triage-exit", type=int)
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.triage_exit is not None:
        print(json.dumps({"exit_code": args.triage_exit, "diagnosis": triage_exit(args.triage_exit)}))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
