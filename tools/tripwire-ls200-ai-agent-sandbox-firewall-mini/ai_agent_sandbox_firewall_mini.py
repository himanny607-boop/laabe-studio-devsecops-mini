#!/usr/bin/env python3
"""AIAgentSandboxFirewall Mini — 8-Rule AI Agent Sandbox, SSRF & Audit Firewall Validator (MIT · LS-200 200th Milestone Companion)."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlparse

RULES = [
    {"rule_id": "AGFM001", "severity": "CRITICAL", "title": "Default-deny tool allowlist not enforced"},
    {"rule_id": "AGFM002", "severity": "CRITICAL", "title": "Raw shell execution enabled without argv allowlist"},
    {"rule_id": "AGFM003", "severity": "CRITICAL", "title": "SSRF RFC1918 & cloud metadata IP deny rules missing"},
    {"rule_id": "AGFM004", "severity": "CRITICAL", "title": "Filesystem traversal & sensitive credential path denylist missing"},
    {"rule_id": "AGFM005", "severity": "CRITICAL", "title": "Destructive tools missing HITL approval gate"},
    {"rule_id": "AGFM006", "severity": "HIGH", "title": "Non-root read-only sandbox & seccomp isolation missing"},
    {"rule_id": "AGFM007", "severity": "HIGH", "title": "DLP PII redaction or prompt-injection shield missing"},
    {"rule_id": "AGFM008", "severity": "HIGH", "title": "SHA-256 tamper-evident hash-chained audit logging disabled"},
]

SHELL_META_RE = re.compile(r"[;&|`$><\n\r]|\$\(|\$\{")


def is_ssrf_blocked(url: str) -> bool:
    u = urlparse(url)
    if u.scheme not in ("https", "http") or not u.hostname:
        return True
    h = u.hostname.lower()
    if h in {"localhost", "169.254.169.254", "metadata.google.internal", "::1"}:
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def is_cmd_safe(cmd: str) -> bool:
    return bool(cmd) and not bool(SHELL_META_RE.search(cmd))


def hash_audit_event(prev: str, agent_id: str, tool: str, decision: str) -> str:
    return hashlib.sha256(f"{prev}|{agent_id}|{tool}|{decision}".encode("utf-8")).hexdigest()


def audit_policy(pol: dict) -> list[dict]:
    out = []
    if pol.get("default_action") != "deny" or not pol.get("allowed_tools"):
        out.append({"rule_id": "AGFM001", "evidence": "default_action != deny"})
    if pol.get("allow_raw_shell", True) is not False:
        out.append({"rule_id": "AGFM002", "evidence": "allow_raw_shell enabled"})
    cidrs = set(pol.get("ssrf_denied_cidrs", []))
    if not {"127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16"}.issubset(cidrs):
        out.append({"rule_id": "AGFM003", "evidence": "SSRF deny CIDRs incomplete"})
    if not (pol.get("fs_block_traversal") is True and pol.get("fs_path_denylist")):
        out.append({"rule_id": "AGFM004", "evidence": "FS traversal/denylist missing"})
    if not pol.get("hitl_required_tools"):
        out.append({"rule_id": "AGFM005", "evidence": "hitl_required_tools empty"})
    sb = pol.get("sandbox", {})
    if not (sb.get("run_as_non_root") is True and sb.get("read_only_rootfs") is True):
        out.append({"rule_id": "AGFM006", "evidence": "sandbox isolation incomplete"})
    if not (pol.get("dlp_pii_redaction") is True and pol.get("output_prompt_injection_shield") is True):
        out.append({"rule_id": "AGFM007", "evidence": "DLP or prompt-injection shield missing"})
    if pol.get("audit_hash_chain") != "sha256":
        out.append({"rule_id": "AGFM008", "evidence": "audit_hash_chain != sha256"})
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="AIAgentSandboxFirewall Mini (8 Rules · LS-200 Companion)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", help="Agent firewall policy JSON")
    p.add_argument("--check-url", help="Check URL against SSRF private/metadata blocklist")
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} {r['title']}" for r in RULES))
        return 0
    if args.check_url:
        blocked = is_ssrf_blocked(args.check_url)
        print(json.dumps({"url": args.check_url, "ssrf_blocked": blocked}))
        return 2 if blocked else 0
    if args.audit:
        res = audit_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": res, "count": len(res)}, indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
