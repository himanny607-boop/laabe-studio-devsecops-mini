#!/usr/bin/env python3
"""CFEdgeWAFBotShield Mini — Zero-Dep 8-Rule Cloudflare Workers Edge WAF & BotShield Validator (MIT)."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "CFWM001", "severity": "CRITICAL", "title": "Edge WAF must run in block mode with OWASP managed ruleset"},
    {"rule_id": "CFWM002", "severity": "CRITICAL", "title": "Auth/checkout endpoints require edge rate limiting"},
    {"rule_id": "CFWM003", "severity": "CRITICAL", "title": "Origin mTLS / authenticated origin pull must prevent origin bypass"},
    {"rule_id": "CFWM004", "severity": "CRITICAL", "title": "No plaintext secrets inside Worker environment vars"},
    {"rule_id": "CFWM005", "severity": "HIGH", "title": "BotShield / JA4 fingerprint scoring must be enabled"},
    {"rule_id": "CFWM006", "severity": "HIGH", "title": "Client IP must be read from CF-Connecting-IP, not XFF"},
    {"rule_id": "CFWM007", "severity": "HIGH", "title": "Reject wildcard CORS '*' combined with credentials=true"},
    {"rule_id": "CFWM008", "severity": "HIGH", "title": "Bypass edge cache on auth/cookie-bearing requests"},
]

WAF_RX = re.compile(r"(union\s+select|or\s+1=1|<script|\.\./)", re.I)
BOT_RX = re.compile(r"(sqlmap|nikto|scrapy|headlesschrome)", re.I)


def audit_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if str(cfg.get("waf_mode", "")).lower() != "block" or not bool(cfg.get("owasp_managed_enabled", False)):
        out.append(RULES[0])
    if not {"/login", "/api/auth"}.issubset(set(cfg.get("rate_limited_paths", []))):
        out.append(RULES[1])
    if not bool(cfg.get("origin_mtls_enabled", False)):
        out.append(RULES[2])
    if bool(cfg.get("plaintext_secrets_in_vars", True)):
        out.append(RULES[3])
    if not bool(cfg.get("bot_shield_enabled", False)):
        out.append(RULES[4])
    if str(cfg.get("client_ip_header", "")) != "CF-Connecting-IP":
        out.append(RULES[5])
    if str(cfg.get("cors_allow_origin", "")) == "*" and bool(cfg.get("cors_allow_credentials", False)):
        out.append(RULES[6])
    if not bool(cfg.get("cache_bypass_on_auth_cookie", False)):
        out.append(RULES[7])
    return out


def eval_request(path_query: str, ua: str) -> str:
    if WAF_RX.search(path_query):
        return "BLOCK"
    if not ua.strip() or BOT_RX.search(ua):
        return "CHALLENGE"
    return "ALLOW"


def sliding_window_allow(prev_c: int, curr_c: int, ratio: float, limit: int) -> bool:
    return (prev_c * (1.0 - max(0.0, min(1.0, ratio))) + curr_c) < float(limit)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="CFEdgeWAFBotShield Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--eval-req", nargs=2, metavar=("PATH_QUERY", "UA"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.eval_req:
        act = eval_request(args.eval_req[0], args.eval_req[1])
        print(json.dumps({"action": act}))
        return 0 if act == "ALLOW" else 2
    if args.audit:
        findings = audit_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
