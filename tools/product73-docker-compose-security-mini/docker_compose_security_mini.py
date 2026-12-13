#!/usr/bin/env python3
"""DockerComposeSecurity Mini (MIT Open-Source Companion for Product73 $9)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any

VERSION = "1.0.0"


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    pattern: str


RULES: tuple[Rule, ...] = (
    Rule("DKRM001", "HIGH", "Unpinned :latest base image in FROM", r"(?im)^\s*FROM\s+[^\s]+:latest(?:\s|$)"),
    Rule("DKRM002", "HIGH", "Explicit USER root in Dockerfile", r"(?im)^\s*USER\s+(?:root|0(?::0)?)\s*$"),
    Rule("DKRM003", "HIGH", "Unverified curl/wget piped to shell", r"(?im)(?:curl|wget)[^\n|]*\|\s*(?:ba)?sh\b"),
    Rule("DKRM004", "HIGH", "privileged: true enabled in Docker Compose", r"(?im)^\s*privileged\s*:\s*true\b"),
    Rule("DKRM005", "HIGH", "Docker socket /var/run/docker.sock mounted", r"(?im)/var/run/docker\.sock"),
    Rule("DKRM006", "HIGH", "network_mode: host shares host network namespace", r"(?im)^\s*network_mode\s*:\s*['\"]?host['\"]?\b"),
    Rule("DKRM007", "HIGH", "Seccomp/AppArmor unconfined", r"(?im)(?:seccomp|apparmor)\s*:\s*unconfined\b"),
    Rule("DKRM008", "HIGH", "Public DB/cache port bound without 127.0.0.1", r"(?im)^\s*-\s*['\"]?(?:0\.0\.0\.0:)?(?:5432|3306|6379):(?:5432|3306|6379)['\"]?"),
)


def scan_text(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in RULES:
        for m in re.finditer(r.pattern, text, re.MULTILINE):
            out.append({"rule_id": r.rule_id, "severity": r.severity, "title": r.title, "line": text.count("\n", 0, m.start()) + 1})
    return out


def score_container_posture(non_root: bool, read_only: bool, cap_drop_all: bool, no_new_privs: bool, pids_limit: int) -> dict[str, Any]:
    score = 0
    if non_root:
        score += 25
    if read_only:
        score += 25
    if cap_drop_all:
        score += 20
    if no_new_privs:
        score += 15
    if 16 <= pids_limit <= 1024:
        score += 15
    return {"score": score, "hardened": score >= 85}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="DockerComposeSecurity Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--scan", type=str)
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)
    if args.list_rules:
        if args.as_json:
            print(json.dumps([dataclasses.asdict(r) for r in RULES], indent=2))
        else:
            for r in RULES:
                print(f"{r.rule_id} [{r.severity}] {r.title}")
        return 0
    if args.scan:
        findings = scan_text(Path(args.scan).read_text(encoding="utf-8", errors="ignore"))
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
        return 0 if not findings else 1
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
