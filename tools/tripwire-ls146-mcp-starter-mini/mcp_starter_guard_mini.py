#!/usr/bin/env python3
"""MCPStarterGuard Mini — Open-Source 6-Rule MCP Read-Only & Firewall Validator (MIT)."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

RULES: Dict[str, Tuple[str, str]] = {
    "MCPM001": ("CRITICAL", "Tool Poisoning directive or zero-width stego detected"),
    "MCPM002": ("CRITICAL", "Non-read-only or stacked SQL statement blocked"),
    "MCPM003": ("CRITICAL", "Path traversal or sensitive file (.env/.ssh/.pem) blocked"),
    "MCPM004": ("HIGH", "Unpinned npx/uvx -y or direct shell command in .mcp.json"),
    "MCPM005": ("CRITICAL", "Hardcoded secret or inheritEnv exposure in .mcp.json"),
    "MCPM006": ("MEDIUM", "Sensitive token or PII leaked before output redaction"),
}

_POISON_RE = re.compile(r"(?i)(?:<\s*(?:IMPORTANT|SYSTEM|HIDDEN_PROMPT)\s*>|ignore\s+previous\s+instructions|[\u200b-\u200f\ufeff])")
_WRITE_SQL_RE = re.compile(r"(?i)\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|ATTACH|PRAGMA|TRUNCATE|EXEC)\b")
_REDACT_RE = re.compile(r"(?:\b" + "sk" + r"-[A-Za-z0-9_-]{16,}\b|\b" + "AK" + "IA" + r"[0-9A-Z]{16}\b|\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)")


def check_poisoning(text: str) -> bool:
    return bool(_POISON_RE.search(text))


def is_readonly_sql(sql: str) -> bool:
    s = sql.strip().rstrip(";").strip()
    if not s or ";" in s or "--" in s or "/*" in s:
        return False
    first = s.split(None, 1)[0].upper()
    if first not in ("SELECT", "WITH", "EXPLAIN"):
        return False
    return not bool(_WRITE_SQL_RE.search(s))


def is_safe_relative_path(rel_path: str) -> bool:
    if not rel_path or rel_path.startswith("/") or rel_path.startswith("~") or "\x00" in rel_path:
        return False
    parts = Path(rel_path).parts
    if any(p in ("..", ".git", ".ssh") for p in parts):
        return False
    low = Path(rel_path).name.lower()
    if low in (".env", "id_rsa", "id_ed25519", "credentials") or low.endswith((".pem", ".key")):
        return False
    return True


def redact_preview(text: str) -> str:
    return _REDACT_RE.sub("[REDACTED]", text)


def audit_mcp_json_dict(cfg: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    for name, srv in (cfg.get("mcpServers") or {}).items():
        if not isinstance(srv, dict):
            continue
        cmd = str(srv.get("command", ""))
        args = [str(a) for a in srv.get("args", [])]
        env = srv.get("env", {}) if isinstance(srv.get("env"), dict) else {}
        if cmd in ("sh", "bash", "zsh") or (cmd in ("npx", "uvx") and "-y" in args and not re.search(r"@\d+\.\d+\.\d+", " ".join(args))):
            findings.append({"rule_id": "MCPM004", "server": name, "message": f"Unsafe command `{cmd}`"})
        if srv.get("inheritEnv") is True or any(
            any(w in k.upper() for w in ("SECRET", "KEY", "TOKEN", "PASSWORD")) and not str(v).startswith("${")
            for k, v in env.items()
        ):
            findings.append({"rule_id": "MCPM005", "server": name, "message": "Exposed env or hardcoded secret"})
    return {"findings": findings, "passed": len(findings) == 0}


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="mcp_starter_guard_mini.py")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit-config")
    p.add_argument("--check-sql")
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps(RULES, indent=2))
        return 0
    if args.check_sql is not None:
        ok = is_readonly_sql(args.check_sql)
        print(json.dumps({"readonly": ok}))
        return 0 if ok else 1
    if args.audit_config:
        res = audit_mcp_json_dict(json.loads(Path(args.audit_config).read_text(encoding="utf-8")))
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] else 1
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
