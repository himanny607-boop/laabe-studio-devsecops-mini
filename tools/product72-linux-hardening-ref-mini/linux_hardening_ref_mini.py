#!/usr/bin/env python3
"""LinuxHardeningRef Mini — MIT Open-Source Companion for Product72 ($9).

8 core Linux/Systemd/Nginx/Caddy hardening rules (LNXM001-LNXM008) + Systemd sandbox scorer.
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
    fix: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("LNXM001", "CRITICAL", "PermitRootLogin enabled in sshd_config",
             r"^\s*PermitRootLogin\s+(?:yes|without-password|prohibit-password)\b",
             "Set PermitRootLogin no and use sudo from a non-root admin user."),
    MiniRule("LNXM002", "CRITICAL", "SSH PasswordAuthentication enabled",
             r"^\s*PasswordAuthentication\s+yes\b",
             "Set PasswordAuthentication no and enforce Ed25519 keys."),
    MiniRule("LNXM003", "CRITICAL", "Kernel ASLR or SYN cookies disabled in sysctl",
             r"^\s*(?:kernel\.randomize_va_space\s*=\s*[01]|net\.ipv4\.tcp_syncookies\s*=\s*0)\b",
             "Set kernel.randomize_va_space = 2 and net.ipv4.tcp_syncookies = 1."),
    MiniRule("LNXM004", "CRITICAL", "Systemd service runs as User=root",
             r"^\s*User\s*=\s*root\b",
             "Use DynamicUser=yes or a dedicated unprivileged service user."),
    MiniRule("LNXM005", "HIGH", "Systemd NoNewPrivileges or ProtectSystem disabled",
             r"^\s*(?:NoNewPrivileges|ProtectSystem)\s*=\s*(?:no|false|0)\b",
             "Set NoNewPrivileges=yes and ProtectSystem=strict."),
    MiniRule("LNXM006", "CRITICAL", "Nginx legacy SSLv3/TLSv1.0/TLSv1.1 protocol enabled",
             r"ssl_protocols[^;\n]*(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1)?(?![.\d]))",
             "Pin ssl_protocols strictly to TLSv1.2 TLSv1.3;"),
    MiniRule("LNXM007", "CRITICAL", "Caddy auto_https disabled in Caddyfile",
             r"\bauto_https\s+off\b",
             "Keep Caddy automatic HTTPS enabled in production."),
    MiniRule("LNXM008", "CRITICAL", "Caddy Admin API exposed on 0.0.0.0",
             r"\badmin\s+0\.0\.0\.0:\d+",
             "Bind Caddy admin strictly to localhost:2019 or admin off."),
)


def scan_text(text: str, filename: str = "server.conf") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for r in RULES:
        rx = re.compile(r.pattern, re.IGNORECASE)
        for line_no, line in enumerate(text.splitlines(), start=1):
            if line.strip().startswith("#"):
                continue
            if rx.search(line):
                findings.append({
                    "rule_id": r.rule_id, "severity": r.severity, "title": r.title,
                    "file": filename, "line": line_no, "fix": r.fix,
                })
    return findings


def score_systemd_unit(unit_text: str) -> dict[str, Any]:
    """Compute a 0-100 sandboxing maturity score for a systemd .service unit."""
    controls = [
        ("non_root", r"(?:DynamicUser\s*=\s*yes|User\s*=\s*(?!root\b)\S+)", 20),
        ("no_new_privs", r"NoNewPrivileges\s*=\s*yes", 15),
        ("protect_system", r"ProtectSystem\s*=\s*(?:strict|full)", 15),
        ("protect_home", r"ProtectHome\s*=\s*yes", 10),
        ("private_tmp", r"PrivateTmp\s*=\s*yes", 10),
        ("drop_caps", r"CapabilityBoundingSet\s*=\s*$", 10),
        ("seccomp", r"SystemCallFilter\s*=", 10),
        ("memory_cap", r"MemoryMax\s*=", 10),
    ]
    score = 0
    matched = []
    for name, pat, pts in controls:
        if re.search(pat, unit_text, re.IGNORECASE | re.MULTILINE):
            score += pts
            matched.append(name)
    return {"score": score, "matched": matched, "hardened": score >= 80}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LinuxHardeningRef Mini (Product72 MIT Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--scan", type=Path, default=None)
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)
    if args.list_rules:
        if args.as_json:
            print(json.dumps([asdict(r) for r in RULES], indent=2))
        else:
            for r in RULES:
                print(f"{r.rule_id} [{r.severity}] {r.title}")
        return 0
    if args.scan:
        if not args.scan.exists():
            return 2
        findings = scan_text(args.scan.read_text(encoding="utf-8", errors="ignore"), args.scan.name)
        print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
        return 1 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
