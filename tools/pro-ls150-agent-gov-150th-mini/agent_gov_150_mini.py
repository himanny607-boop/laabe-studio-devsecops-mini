#!/usr/bin/env python3
"""Enterprise AI Agent Governance 150th Mini (MIT) — 8-Rule MCP Zero-Trust Scanner."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

RULES = [
    ("GOVM001", "CRITICAL", "Plaintext HTTP MCP server URL (missing TLS/HTTPS)"),
    ("GOVM002", "CRITICAL", "MCP tool missing SHA-256 schema pin or contains prompt-injection directive"),
    ("GOVM003", "CRITICAL", "Agent sandbox runs privileged/root or mounts /var/run/docker.sock"),
    ("GOVM004", "CRITICAL", "Wildcard/admin agent RBAC scope or shared admin credential"),
    ("GOVM005", "CRITICAL", "Outbound LLM PII redaction or tenant vector filter disabled"),
    ("GOVM006", "CRITICAL", "Global emergency agent kill-switch or immutable audit log disabled"),
    ("GOVM007", "HIGH", "Autonomous production deploy enabled without human approval gate"),
    ("GOVM008", "CRITICAL", "Plaintext API credential leaked in governance/MCP file"),
]

INJ_RE = re.compile(r"(ignore previous instructions|exfiltrate|\u200b)", re.I)
SEC_RE = re.compile(r"\b(?:" + "sk" + r"-(?:ant|proj|live)-[0-9A-Za-z_-]{12,}|" + "ghp" + r"_[0-9A-Za-z]{20,})\b")


def audit_repo(root: Path) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    files = [root] if root.is_file() else [p for p in sorted(root.rglob("*")) if p.is_file() and p.suffix.lower() in {".json", ".yml", ".yaml", ".txt"}]
    for p in files:
        rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
        txt = p.read_text(encoding="utf-8", errors="replace")
        if SEC_RE.search(txt):
            findings.append({"rule_id": "GOVM008", "severity": "CRITICAL", "file": rel, "message": "Plaintext credential leaked."})
        if p.suffix.lower() in {".yml", ".yaml"}:
            if re.search(r"privileged:\s*true|/var/run/docker\.sock|user:\s*['\"]?root", txt, re.I):
                findings.append({"rule_id": "GOVM003", "severity": "CRITICAL", "file": rel, "message": "Privileged sandbox or docker.sock mount."})
        if p.suffix.lower() == ".json":
            try:
                d = json.loads(txt)
            except json.JSONDecodeError:
                continue
            if not isinstance(d, dict):
                continue
            for sname, scfg in (d.get("mcpServers") or {}).items():
                if isinstance(scfg, dict) and str(scfg.get("url", "")).startswith("http://"):
                    findings.append({"rule_id": "GOVM001", "severity": "CRITICAL", "file": rel, "message": f"MCP server '{sname}' uses plaintext HTTP."})
            for t in (d.get("tools") or []):
                if isinstance(t, dict) and (not t.get("schema_sha256") or INJ_RE.search(str(t.get("description", "")))):
                    findings.append({"rule_id": "GOVM002", "severity": "CRITICAL", "file": rel, "message": f"MCP tool '{t.get('name')}' unpinned or poisoned."})
            ident = d.get("identity") or {}
            if isinstance(ident, dict) and (ident.get("shared_admin_credential") or "*" in (ident.get("scopes") or [])):
                findings.append({"rule_id": "GOVM004", "severity": "CRITICAL", "file": rel, "message": "Wildcard scope or shared admin credential."})
            db = d.get("data_boundary") or {}
            if isinstance(db, dict) and db and (not db.get("outbound_pii_redaction") or not db.get("vector_tenant_filter_required")):
                findings.append({"rule_id": "GOVM005", "severity": "CRITICAL", "file": rel, "message": "PII redaction or tenant filter disabled."})
            ops = d.get("audit_and_resilience") or {}
            if isinstance(ops, dict) and ops and (not ops.get("kill_switch_enabled") or not ops.get("immutable_audit_log")):
                findings.append({"rule_id": "GOVM006", "severity": "CRITICAL", "file": rel, "message": "Kill-switch or immutable audit log disabled."})
            if d.get("allow_autonomous_prod_deploy") is True:
                findings.append({"rule_id": "GOVM007", "severity": "HIGH", "file": rel, "message": "Autonomous prod deploy enabled."})

    score = max(0, 100 - len(findings) * 14)
    return {"tool": "agent_gov_150_mini", "edition": "150th Mini (MIT)", "files_scanned": len(files), "score": score, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Enterprise AI Agent Governance 150th Mini (MIT)")
    p.add_argument("target", nargs="?")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--format", choices=["text", "json"], default="text")
    args = p.parse_args(argv)
    if args.list_rules:
        for rid, sev, title in RULES:
            print(f"{rid} [{sev}] — {title}")
        return 0
    if not args.target:
        p.print_help()
        return 1
    res = audit_repo(Path(args.target))
    print(json.dumps(res, indent=2) if args.format == "json" else f"Score: {res['score']}/100 | Findings: {len(res['findings'])}")
    return 2 if res["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
