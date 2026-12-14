#!/usr/bin/env python3
"""LinuxSystemdEbpfTriage Mini (MIT) — 8-rule Linux systemd/journalctl/ss/eBPF diagnostic validator."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

VERSION = "1.0.0"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str


RULES: tuple[Rule, ...] = (
    Rule("LSEM001", "CRITICAL", "systemd service disables auto-recovery (Restart=no)"),
    Rule("LSEM002", "HIGH", "Missing cgroup v2 MemoryMax limit on production service"),
    Rule("LSEM003", "CRITICAL", "Service runs as root without NoNewPrivileges=yes and ProtectSystem=strict"),
    Rule("LSEM004", "HIGH", "journald Storage=volatile loses crash diagnostics on reboot"),
    Rule("LSEM005", "HIGH", "net.core.somaxconn too low (< 1024) causing TCP listen drops"),
    Rule("LSEM006", "CRITICAL", "High CLOSE_WAIT socket count (>= 200) indicating FD leak"),
    Rule("LSEM007", "CRITICAL", "kernel.unprivileged_bpf_disabled=0 exposes eBPF attack surface"),
    Rule("LSEM008", "CRITICAL", "OOM-killer event detected in diagnostic log"),
)

QUICK_RECIPES: tuple[dict[str, str], ...] = (
    {"id": "LNXT001", "tool": "systemd", "title": "List failed units", "command": "systemctl --failed --no-pager"},
    {"id": "LNXT005", "tool": "systemd", "title": "Inspect cgroups v2 limits", "command": "systemctl show <SERVICE> -p MemoryCurrent,MemoryMax,TasksCurrent,TasksMax"},
    {"id": "LNXT026", "tool": "journalctl", "title": "Unit errors in window", "command": "journalctl -u <SERVICE> -p err..emerg --since '30 min ago' --no-pager"},
    {"id": "LNXT030", "tool": "journalctl", "title": "Hunt kernel OOM killer", "command": "journalctl -k -g 'Out of memory|Killed process|oom-kill' --no-pager"},
    {"id": "LNXT051", "tool": "ss", "title": "Listening sockets & PIDs", "command": "ss -tulnp"},
    {"id": "LNXT054", "tool": "ss", "title": "Find CLOSE_WAIT leaks", "command": "ss -antp state close-wait"},
    {"id": "LNXT076", "tool": "eBPF", "title": "List loaded eBPF progs", "command": "bpftool prog show"},
    {"id": "LNXT081", "tool": "eBPF", "title": "Trace TCP retransmits", "command": "bpftrace -e 'tracepoint:tcp:tcp_retransmit_skb { @[comm, pid] = count(); }'"},
)


def audit_text(content: str) -> list[dict]:
    low = content.lower()
    m_so = re.search(r"net\.core\.somaxconn\s*=\s*(\d+)", low)
    m_cw = re.search(r"close_wait_count\s*[:=]\s*(\d+)", low)
    checks = [
        ("LSEM001", bool(re.search(r"restart\s*=\s*no\b", low)) or not bool(re.search(r"restart\s*=\s*(?:on-failure|always)", low))),
        ("LSEM002", not bool(re.search(r"memorymax\s*=", low))),
        ("LSEM003", bool(re.search(r"user\s*=\s*root\b", low)) or not (bool(re.search(r"nonewprivileges\s*=\s*(?:yes|true)", low)) and bool(re.search(r"protectsystem\s*=\s*(?:strict|full)", low)))),
        ("LSEM004", bool(re.search(r"storage\s*=\s*volatile", low)) or not bool(re.search(r"storage\s*=\s*persistent", low))),
        ("LSEM005", not m_so or int(m_so.group(1)) < 1024),
        ("LSEM006", bool(m_cw and int(m_cw.group(1)) >= 200)),
        ("LSEM007", bool(re.search(r"unprivileged_bpf_disabled\s*=\s*0\b", low)) or not bool(re.search(r"unprivileged_bpf_disabled\s*=\s*[12]\b", low))),
        ("LSEM008", bool(re.search(r"out of memory|oom-kill|oom_events\s*[:=]\s*[1-9]", low))),
    ]
    rmap = {r.rule_id: r for r in RULES}
    return [{"rule_id": rmap[rid].rule_id, "severity": rmap[rid].severity, "title": rmap[rid].title} for rid, hit in checks if hit]


def lookup_triage(query: str) -> list[dict[str, str]]:
    q = query.strip().lower()
    return [r for r in QUICK_RECIPES if not q or q in " ".join(r.values()).lower()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LinuxSystemdEbpfTriage Mini (MIT)")
    ap.add_argument("target", nargs="?")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--lookup-triage", metavar="QUERY")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2) if args.format == "json" else "\n".join(f"{r.rule_id} [{r.severity}] {r.title}" for r in RULES))
        return 0
    if args.lookup_triage is not None:
        print(json.dumps(lookup_triage(args.lookup_triage), indent=2))
        return 0
    if not args.target:
        ap.error("Provide target file, --list-rules, or --lookup-triage")
    findings = audit_text(Path(args.target).read_text(encoding="utf-8"))
    print(json.dumps({"findings_count": len(findings), "findings": findings}, indent=2) if args.format == "json" else f"Findings: {len(findings)}")
    return 2 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
