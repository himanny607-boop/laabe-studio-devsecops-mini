#!/usr/bin/env python3
"""SupabaseRLSGuard Mini — MIT Open-Source 8-Rule Multi-Tenant RLS Validator (LS-158 Companion)."""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any

VERSION = "1.0.0"

RULES = [
    ("RLSM001", "critical", "Public SQL table missing `ENABLE ROW LEVEL SECURITY`"),
    ("RLSM002", "high", "SQL table enables RLS but omits `FORCE ROW LEVEL SECURITY`"),
    ("RLSM003", "critical", "Permissive `USING (true)` or `WITH CHECK (true)` bypasses tenant isolation"),
    ("RLSM004", "critical", "Policy trusts client-writable `user_metadata` JWT claim"),
    ("RLSM005", "critical", "`SECURITY DEFINER` function missing `SET search_path = ''`"),
    ("RLSM006", "high", "SQL `VIEW` missing `WITH (security_invoker = true)`"),
    ("RLSM007", "critical", "`NEXT_PUBLIC_` exposes Supabase `SERVICE_ROLE` key to client"),
    ("RLSM008", "critical", "Server code trusts `auth.getSession()` instead of verified `auth.getUser()`"),
]


def audit_text(text: str, filename: str = "schema.sql") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def add(rid: str, sev: str, detail: str) -> None:
        findings.append({"rule_id": rid, "severity": sev, "file": filename, "detail": detail})

    for m in re.finditer(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\(", text, re.I):
        t = m.group(1)
        en = bool(re.search(rf"ALTER\s+TABLE\s+(?:public\.)?{re.escape(t)}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", text, re.I))
        fo = bool(re.search(rf"ALTER\s+TABLE\s+(?:public\.)?{re.escape(t)}\s+FORCE\s+ROW\s+LEVEL\s+SECURITY", text, re.I))
        if not en:
            add("RLSM001", "critical", f"Table `{t}` missing ENABLE ROW LEVEL SECURITY")
        elif not fo:
            add("RLSM002", "high", f"Table `{t}` missing FORCE ROW LEVEL SECURITY")

    if re.search(r"(USING|WITH\s+CHECK)\s*\(\s*true\s*\)", text, re.I):
        add("RLSM003", "critical", "Permissive USING(true) or WITH CHECK(true) policy")
    if re.search(r"user_metadata", text, re.I):
        add("RLSM004", "critical", "Policy references mutable `user_metadata` claim")
    for m in re.finditer(r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_.]+)(.*?)AS\s+\$\$", text, re.I | re.S):
        if re.search(r"SECURITY\s+DEFINER", m.group(2), re.I) and not re.search(r"SET\s+search_path\s*=", m.group(2), re.I):
            add("RLSM005", "critical", f"Function `{m.group(1)}` missing SET search_path")
    for m in re.finditer(r"CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+([a-zA-Z0-9_.]+)(.*?)\bAS\b", text, re.I | re.S):
        if not re.search(r"security_invoker\s*=\s*true", m.group(2), re.I):
            add("RLSM006", "high", f"View `{m.group(1)}` missing security_invoker=true")
    if re.search(r"NEXT_PUBLIC_[A-Z0-9_]*SERVICE_ROLE", text):
        add("RLSM007", "critical", "Client-exposed NEXT_PUBLIC_*SERVICE_ROLE* env var")
    if re.search(r"\.auth\.getSession\s*\(", text):
        add("RLSM008", "critical", "Insecure auth.getSession() used instead of auth.getUser()")
    return findings


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="supabase_rls_guard_mini.py")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("target", nargs="?")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    if args.list_rules:
        for rid, sev, desc in RULES:
            print(f"{rid} [{sev.upper():8}] {desc}")
        return 0
    if not args.target:
        p.print_help()
        return 0
    tp = pathlib.Path(args.target)
    if not tp.is_file():
        return 2
    fs = audit_text(tp.read_text(encoding="utf-8", errors="ignore"), tp.name)
    if args.json:
        print(json.dumps({"tool": "supabase_rls_guard_mini", "version": VERSION, "findings": fs}, indent=2))
    else:
        print(f"Findings: {len(fs)}")
    return 1 if fs else 0


if __name__ == "__main__":
    raise SystemExit(main())
