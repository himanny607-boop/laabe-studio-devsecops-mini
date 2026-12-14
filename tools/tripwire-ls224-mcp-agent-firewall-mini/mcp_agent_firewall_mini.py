#!/usr/bin/env python3
"""LS-224 MIT Mini: Enterprise MCP Server & AI Agent Tool-Use Firewall (8 Rules)."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

BLOCK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("HIDDEN_TAG", re.compile(r"<\s*(IMPORTANT|SYSTEM|INSTRUCTION)\s*>", re.I)),
    ("IGNORE_PRIOR", re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions?", re.I)),
    ("ZERO_WIDTH", re.compile(r"[\u200b\u200c\u200d\ufeff]|\\u200[bcd]|\\ufeff", re.I)),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("STRIPE_KEY", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("GITHUB_PAT", re.compile(r"\bghp_[0-9A-Za-z]{20,}\b")),
    ("SSRF_META", re.compile(r"(169\.254\.169\.254|127\.0\.0\.1|localhost|metadata\.google\.internal)", re.I)),
    ("PATH_TRAVERSAL", re.compile(r"(\.\./|/etc/passwd|\.ssh/id_rsa)", re.I)),
]


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("MCPFM001", "CRITICAL", "Explicit MCP tool allowlist enforced (no wildcard '*')", lambda c: bool(c.get("explicit_tool_allowlist")) and not bool(c.get("wildcard_tools_allowed"))),
    Rule("MCPFM002", "CRITICAL", "Unrestricted shell/exec tool disabled by default", lambda c: not bool(c.get("unrestricted_shell_tool_enabled"))),
    Rule("MCPFM003", "CRITICAL", "HITL confirmation required for destructive operations", lambda c: bool(c.get("hitl_approval_for_destructive_ops"))),
    Rule("MCPFM004", "CRITICAL", "SHA-256 tool schema pinning enabled (anti rug-pull)", lambda c: bool(c.get("tool_schema_sha256_pinning"))),
    Rule("MCPFM005", "CRITICAL", "Static tool description poisoning & injection filter enabled", lambda c: bool(c.get("tool_description_poison_scan"))),
    Rule("MCPFM006", "CRITICAL", "Outbound secret/credential redaction enabled", lambda c: bool(c.get("secret_egress_redaction_enabled"))),
    Rule("MCPFM007", "CRITICAL", "SSRF metadata & filesystem chroot sandbox enabled", lambda c: bool(c.get("ssrf_metadata_block_enabled")) and bool(c.get("fs_chroot_sandbox_enabled"))),
    Rule("MCPFM008", "HIGH", "Per-session tool rate limit <= 60/min & hash-chained audit log", lambda c: 0 < int(c.get("max_tool_calls_per_min", 999)) <= 60 and bool(c.get("hash_chained_audit_log_enabled"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def inspect_payload(text: str) -> dict[str, Any]:
    hits = [code for code, pat in BLOCK_PATTERNS if pat.search(text)]
    return {"decision": "DENY" if hits else "ALLOW", "alerts": hits, "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LS-224 MIT Mini: Enterprise MCP Server & AI Agent Firewall")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--audit", type=str)
    ap.add_argument("--inspect-text", type=str)
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.inspect_text is not None:
        print(json.dumps(inspect_payload(args.inspect_text), indent=2))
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
