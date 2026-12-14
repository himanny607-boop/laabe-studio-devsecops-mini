#!/usr/bin/env python3
"""curl, HTTP/2-3, DNS (dig), TLS (openssl) & tcpdump Prod Triage Mini (MIT · 8 Core Rules · Product87 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "NETM001", "severity": "CRITICAL", "title": "TLS 1.3 disabled or legacy TLS 1.0/1.1 still enabled"},
    {"rule_id": "NETM002", "severity": "CRITICAL", "title": "TLS certificate expires < 14 days or intermediate chain incomplete"},
    {"rule_id": "NETM003", "severity": "CRITICAL", "title": "DNSSEC validation disabled or broken RRSIG chain"},
    {"rule_id": "NETM004", "severity": "CRITICAL", "title": "Unbounded client/proxy connect or read timeouts (<= 0 or > 30s)"},
    {"rule_id": "NETM005", "severity": "HIGH", "title": "HTTP/2 ALPN negotiation disabled on TLS 443 edge"},
    {"rule_id": "NETM006", "severity": "HIGH", "title": "Conntrack utilization >= 80% or listen queue drops > 0"},
    {"rule_id": "NETM007", "severity": "HIGH", "title": "Path MTU Discovery ICMP Fragmentation Needed blocked"},
    {"rule_id": "NETM008", "severity": "HIGH", "title": "Origin keepalive timeout <= proxy idle timeout (502 race)"},
]

INCIDENTS = {
    "tls-handshake-fail": "Run openssl s_client -servername $HOST -connect $HOST:443 -verify_return_error to inspect expiry, chain, and alert code.",
    "dns-servfail": "Compare dig +dnssec vs dig +cd @1.1.1.1 to isolate broken DNSSEC RRSIG/DS signatures.",
    "http-502-504": "Run curl -w dns/connect/tls/ttfb/total and compare edge vs --resolve direct origin IP.",
    "mtu-blackhole": "Run ping -M do -s 1472 vs -s 1372 and capture ICMP type 3 code 4 via tcpdump.",
    "tcp-rst-storm": "Inspect ss -lnt Recv-Q backlog, nstat TcpExtListenDrops, and nf_conntrack_count.",
    "http3-quic-fail": "Probe curl --http3-only and nc -zvu $HOST 443 to check UDP/443 firewall path.",
}


def audit_net_posture(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not bool(cfg.get("tls13_enabled", False)) or bool(cfg.get("legacy_tls_enabled", True)):
        out.append(RULES[0])
    if int(cfg.get("cert_days_remaining", 0)) < 14 or not bool(cfg.get("cert_chain_complete", False)):
        out.append(RULES[1])
    if not bool(cfg.get("dnssec_valid", False)):
        out.append(RULES[2])
    t = int(cfg.get("timeout_sec", 0))
    if t <= 0 or t > 30:
        out.append(RULES[3])
    if not bool(cfg.get("http2_alpn_enabled", False)):
        out.append(RULES[4])
    if int(cfg.get("conntrack_pct", 100)) >= 80 or int(cfg.get("listen_drops", 1)) > 0:
        out.append(RULES[5])
    if not bool(cfg.get("pmtud_icmp_allowed", False)):
        out.append(RULES[6])
    if not bool(cfg.get("origin_keepalive_gt_proxy", False)):
        out.append(RULES[7])
    return out


def triage_incident(key: str) -> dict[str, Any]:
    k = key.strip().lower()
    if k in INCIDENTS:
        return {"incident": k, "found": True, "guidance": INCIDENTS[k]}
    return {"incident": k, "found": False, "available": sorted(INCIDENTS)}


def is_tls_cert_healthy(days_remaining: int, chain_complete: bool) -> bool:
    return days_remaining >= 14 and chain_complete


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="curl/HTTP2-3/DNS/TLS/tcpdump Network Prod Triage Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--triage-incident", type=str)
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.triage_incident:
        res = triage_incident(args.triage_incident)
        print(json.dumps(res, indent=2))
        return 0 if res["found"] else 2
    if args.audit:
        findings = audit_net_posture(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
