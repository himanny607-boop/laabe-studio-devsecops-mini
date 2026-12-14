#!/usr/bin/env python3
"""ProxyTlsHttp3Triage Mini — Zero-Dep 8-Rule Nginx/HAProxy/Envoy TLS 1.3 & HTTP/3 502/504 Triage Validator (MIT)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "PXTM001", "severity": "CRITICAL", "title": "Upstream HTTP/1.1 keepalive >= 32 required to prevent 502 resets"},
    {"rule_id": "PXTM002", "severity": "CRITICAL", "title": "Connect timeout <= 10s and read timeout <= 120s required"},
    {"rule_id": "PXTM003", "severity": "CRITICAL", "title": "Enforce TLS 1.2+ and enable TLS 1.3"},
    {"rule_id": "PXTM004", "severity": "CRITICAL", "title": "TLS certificate expiry runway must exceed 14 days"},
    {"rule_id": "PXTM005", "severity": "HIGH", "title": "HTTP/3 QUIC requires UDP rmem_max >= 2.5MB"},
    {"rule_id": "PXTM006", "severity": "HIGH", "title": "Disable global 0-RTT early data on non-idempotent APIs"},
    {"rule_id": "PXTM007", "severity": "HIGH", "title": "Enable active health checks and outlier ejection"},
    {"rule_id": "PXTM008", "severity": "HIGH", "title": "Disable server_tokens and restrict trusted X-Forwarded-For CIDRs"},
]


def audit_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if str(cfg.get("proxy_http_version", "")) != "1.1" or int(cfg.get("upstream_keepalive", 0)) < 32:
        out.append(RULES[0])
    if int(cfg.get("proxy_connect_timeout_sec", 99)) > 10 or int(cfg.get("proxy_read_timeout_sec", 999)) > 120:
        out.append(RULES[1])
    if str(cfg.get("tls_min_version", "1.0")) not in {"1.2", "1.3"} or not bool(cfg.get("tls_1_3", False)):
        out.append(RULES[2])
    if int(cfg.get("cert_days_remaining", 0)) <= 14:
        out.append(RULES[3])
    if bool(cfg.get("http3_quic", False)) and int(cfg.get("udp_rmem_max_bytes", 0)) < 2500000:
        out.append(RULES[4])
    if bool(cfg.get("zero_rtt_early_data", True)):
        out.append(RULES[5])
    if not (bool(cfg.get("active_healthcheck", False)) and bool(cfg.get("outlier_ejection", False))):
        out.append(RULES[6])
    if bool(cfg.get("server_tokens", True)) or not bool(cfg.get("xff_trusted_cidrs_only", False)):
        out.append(RULES[7])
    return out


def triage_5xx(code: int, flag: str = "") -> dict[str, Any]:
    f = flag.upper().strip()
    causes = {
        "UH": "Envoy no healthy upstream hosts",
        "UF": "Envoy upstream connect failure",
        "UO": "Envoy circuit breaker overflow",
        "UT": "Envoy upstream timeout (504)",
        "SH": "HAProxy server response timeout (504)",
        "SC": "HAProxy server connect failure (502/503)",
    }
    if f in causes:
        cause = causes[f]
    elif code == 502:
        cause = "Bad Gateway: upstream reset, keepalive race, or oversized header"
    elif code == 503:
        cause = "Service Unavailable: backend queue saturation or zero healthy hosts"
    elif code == 504:
        cause = "Gateway Timeout: slow upstream, DNS stall, or TCP backlog drop"
    else:
        cause = "Check proxy access logs and upstream latency"
    return {"status_code": code, "flag": f, "root_cause": cause}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="ProxyTlsHttp3Triage Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--triage-5xx", type=int)
    p.add_argument("--flag", type=str, default="")
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.triage_5xx is not None:
        print(json.dumps(triage_5xx(args.triage_5xx, args.flag), indent=2))
        return 0
    if args.audit:
        findings = audit_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
