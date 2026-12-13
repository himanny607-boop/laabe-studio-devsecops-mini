#!/usr/bin/env python3
"""VPSDockerHardening Mini (MIT) — 8-rule Ubuntu/Docker VPS security quick-auditor."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

RULES = {
    "VPSM001": ("CRITICAL", "SSH PermitRootLogin enabled"),
    "VPSM002": ("CRITICAL", "SSH PasswordAuthentication enabled"),
    "VPSM003": ("HIGH", "UFW script missing DOCKER-USER chain guard"),
    "VPSM004": ("CRITICAL", "Docker Compose container runs privileged: true"),
    "VPSM005": ("CRITICAL", "Docker socket (/var/run/docker.sock) mounted"),
    "VPSM006": ("CRITICAL", "Database port exposed publicly on 0.0.0.0"),
    "VPSM007": ("HIGH", "Mutable ':latest' container image tag used"),
    "VPSM008": ("CRITICAL", "Backup command lacks encryption (AES-256/age/GPG)"),
}


def scan_config(text: str, filename: str = "docker-compose.yml") -> dict:
    findings: list[dict] = []

    def add(rid: str, detail: str) -> None:
        sev, title = RULES[rid]
        findings.append({"rule_id": rid, "severity": sev, "title": title, "file": filename, "detail": detail})

    if re.search(r"(?im)^\s*PermitRootLogin\s+yes\b", text):
        add("VPSM001", "PermitRootLogin yes allows direct root SSH login.")
    if re.search(r"(?im)^\s*PasswordAuthentication\s+yes\b", text):
        add("VPSM002", "PasswordAuthentication yes enables brute-force login.")
    if re.search(r"(?i)\bufw\s+allow\b", text) and "DOCKER-USER" not in text:
        add("VPSM003", "UFW rules present without DOCKER-USER iptables guard.")
    if re.search(r"(?i)privileged\s*:\s*true", text):
        add("VPSM004", "Container granted privileged: true.")
    if "/var/run/docker.sock" in text:
        add("VPSM005", "Host Docker socket mounted into container.")
    if re.search(r"0\.0\.0\.0:(?:5432|3306|6379|27017):", text):
        add("VPSM006", "Internal database port bound to 0.0.0.0.")
    if re.search(r"(?i)image\s*:\s*\S+:latest\b", text):
        add("VPSM007", "Unpinned ':latest' container image.")
    if re.search(r"(?i)tar\s+-[a-z]*c[a-z]*f", text) and not re.search(r"(?i)(aes-256|openssl\s+enc|age\s+-r|gpg\s+--encrypt)", text):
        add("VPSM008", "Plaintext tar backup without encryption.")

    score = max(0, 100 - sum({"CRITICAL": 25, "HIGH": 15}.get(f["severity"], 10) for f in findings))
    return {"tool": "vps-docker-hardening-mini", "file": filename, "score": score, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="VPSDockerHardening Mini (MIT companion for LS-152 $29)")
    p.add_argument("target", nargs="?", help="Config/compose/script file to scan")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--format", choices=["text", "json"], default="text")
    args = p.parse_args(argv)
    if args.list_rules:
        for k, (sev, desc) in sorted(RULES.items()):
            print(f"{k} [{sev:8s}] {desc}")
        return 0
    if not args.target or not Path(args.target).is_file():
        print("Usage: vps_docker_hardening_mini.py <config_file> [--format text|json]", file=sys.stderr)
        return 2
    path = Path(args.target)
    res = scan_config(path.read_text(encoding="utf-8", errors="replace"), path.name)
    if args.format == "json":
        print(json.dumps(res, indent=2))
    else:
        print(f"VPSDockerHardening Mini | File: {res['file']} | Score: {res['score']}/100")
        for f in res["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']}: {f['detail']}")
    return 0 if not res["findings"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
