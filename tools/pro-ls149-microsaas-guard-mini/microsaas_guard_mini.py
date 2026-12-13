#!/usr/bin/env python3
"""MicroSaaS Guard Mini (MIT) — 6-Rule Next.js, Stripe Webhook & MCP Route Auditor."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

RULES = [
    ("MSGM001", "CRITICAL", "Stripe webhook route missing raw-body HMAC signature verification"),
    ("MSGM002", "CRITICAL", "Protected AI/MCP API route missing Bearer/RBAC check"),
    ("MSGM003", "CRITICAL", "MCP guard missing tool allowlist or SSRF private-IP block"),
    ("MSGM004", "HIGH", "next.config missing poweredByHeader: false or CSP header"),
    ("MSGM005", "CRITICAL", "Dockerfile runs as root or uses mutable :latest tag"),
    ("MSGM006", "CRITICAL", "Hardcoded Stripe/LLM credential or unsafe eval() detected"),
]

SECRET_RE = re.compile(r"\b(?:" + "sk" + r"_(?:live|test)_[0-9A-Za-z]{12,}|" + "whsec" + r"_[0-9A-Za-z]{16,})\b")
EVAL_RE = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")


def audit_dir(root: Path) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    files = [root] if root.is_file() else [p for p in sorted(root.rglob("*")) if p.is_file()]
    for p in files:
        rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
        txt = p.read_text(encoding="utf-8", errors="replace")
        nl = p.name.lower()

        if "webhooks/stripe" in rel and nl.endswith((".ts", ".js")):
            if "verifyStripeWebhookSignature" not in txt and "constructEvent" not in txt:
                findings.append({"rule_id": "MSGM001", "severity": "CRITICAL", "file": rel, "message": "Missing Stripe HMAC verification."})
        if ("api/agent" in rel or "api/mcp" in rel) and nl.endswith((".ts", ".js")):
            if ("verifyBearerToken" not in txt and "getServerSession" not in txt) or ("assertPermission" not in txt and "hasPermission" not in txt):
                findings.append({"rule_id": "MSGM002", "severity": "CRITICAL", "file": rel, "message": "API route missing auth or RBAC."})
        if "mcp-guard" in rel and nl.endswith((".ts", ".js")):
            if "allowlist" not in txt.lower() or not re.search(r"169\\?\.254\\?\.169\\?\.254|127\\?\.0\\?\.0\\?\.1", txt):
                findings.append({"rule_id": "MSGM003", "severity": "CRITICAL", "file": rel, "message": "MCP guard missing allowlist/SSRF block."})
        if nl.startswith("next.config."):
            if "poweredByHeader: false" not in txt or "Content-Security-Policy" not in txt:
                findings.append({"rule_id": "MSGM004", "severity": "HIGH", "file": rel, "message": "next.config missing security headers."})
        if nl == "dockerfile":
            if re.search(r"FROM\s+\S+:latest\b", txt, re.I) or not re.search(r"^\s*USER\s+(?!root\b)\S+", txt, re.M):
                findings.append({"rule_id": "MSGM005", "severity": "CRITICAL", "file": rel, "message": "Dockerfile root/latest risk."})
        if SECRET_RE.search(txt) or (nl.endswith((".ts", ".tsx", ".js")) and EVAL_RE.search(txt)):
            findings.append({"rule_id": "MSGM006", "severity": "CRITICAL", "file": rel, "message": "Hardcoded secret or eval() detected."})

    score = max(0, 100 - len(findings) * 18)
    return {"tool": "microsaas_guard_mini", "files_scanned": len(files), "score": score, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="MicroSaaS Guard Mini (MIT)")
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
    res = audit_dir(Path(args.target))
    print(json.dumps(res, indent=2) if args.format == "json" else f"Score: {res['score']}/100 | Findings: {len(res['findings'])}")
    return 2 if res["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
