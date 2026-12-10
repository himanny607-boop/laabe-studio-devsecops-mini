#!/usr/bin/env python3
"""PostgresRLS Mini (Product38) — 免费纯 Python 3 零依赖 PostgreSQL / Supabase RLS 离线漏洞扫描器。

MIT License — Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)
Website: https://laabe-studio.pages.dev/
Upgrade to PostgresRLSGuard Pro (LS-68, $99): 28 rules (RLS001-RLS028), --emit-rls-patch & SARIF 2.1.0.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

__version__ = "1.0.0"
__sku__ = "Product38"

SEVERITY_ORDER: Dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEVERITY_PENALTY: Dict[str, int] = {"CRITICAL": 22, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

RULES: Dict[str, Dict[str, str]] = {
    "RLSM001": {
        "title": "Multi-Tenant / Sensitive Table Missing ENABLE ROW LEVEL SECURITY",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "remediation": "Add 'ALTER TABLE <table> ENABLE ROW LEVEL SECURITY;' and define least-privilege policies.",
    },
    "RLSM002": {
        "title": "RLS Enabled Without FORCE ROW LEVEL SECURITY",
        "severity": "HIGH",
        "cwe": "CWE-863",
        "remediation": "Add 'ALTER TABLE <table> FORCE ROW LEVEL SECURITY;' so table owners cannot bypass RLS.",
    },
    "RLSM003": {
        "title": "RLS Enabled With Zero CREATE POLICY Definitions",
        "severity": "MEDIUM",
        "cwe": "CWE-284",
        "remediation": "Add explicit SELECT/INSERT/UPDATE/DELETE policies scoped to authenticated tenant/user identity.",
    },
    "RLSM004": {
        "title": "Wide-Open RLS Policy USING (true) Exposes All Rows",
        "severity": "CRITICAL",
        "cwe": "CWE-285",
        "remediation": "Replace USING (true) with a strict ownership check such as 'USING ((SELECT auth.uid()) = user_id)'.",
    },
    "RLSM005": {
        "title": "Wide-Open RLS Policy WITH CHECK (true) Allows Cross-Tenant Writes",
        "severity": "CRITICAL",
        "cwe": "CWE-285",
        "remediation": "Constrain WITH CHECK to verify row ownership against the authenticated user/tenant claim.",
    },
    "RLSM006": {
        "title": "SECURITY DEFINER Function Missing Safe SET search_path",
        "severity": "CRITICAL",
        "cwe": "CWE-426",
        "remediation": "Add 'SET search_path = pg_catalog, pg_temp' (or '') to every SECURITY DEFINER function.",
    },
    "RLSM007": {
        "title": "Broad GRANT Privilege Assigned to PUBLIC or anon Role",
        "severity": "CRITICAL",
        "cwe": "CWE-732",
        "remediation": "Revoke PUBLIC/anon write or ALL grants and scope permissions strictly to authenticated roles.",
    },
    "RLSM008": {
        "title": "Supabase RLS Trusts Mutable user_metadata or Migration Disables RLS",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "remediation": "Never authorize on user_metadata (use app_metadata) and never run DISABLE ROW LEVEL SECURITY in migrations.",
    },
}

_OWNERSHIP_COLS = {"tenant_id", "user_id", "owner_id", "org_id", "organization_id", "account_id"}
_SENSITIVE_NAMES = ("user", "account", "tenant", "org", "customer", "order", "invoice", "payment", "profile", "secret", "document")
_TRUTHY_RE = re.compile(r"^\s*(?:true|1\s*=\s*1|'t'::boolean)\s*$", re.IGNORECASE)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    cwe: str
    file_path: str
    line: int
    object_name: str
    evidence: str
    remediation: str


def _norm(ident: str) -> str:
    parts = [p.strip().strip('"').strip("'").lower() for p in ident.strip().split(".")]
    cleaned = [p for p in parts if p]
    if len(cleaned) == 1:
        return f"public.{cleaned[0]}"
    return ".".join(cleaned)


def split_statements(raw_text: str) -> List[Tuple[int, str]]:
    """切分 PostgreSQL SQL 语句并保留起始行号，兼容注释、单引号与 $$ Dollar-Quoting。"""
    stmts: List[Tuple[int, str]] = []
    n = len(raw_text)
    i = 0
    line = 1
    start_line = 1
    buf: List[str] = []
    in_sq = False
    in_lc = False
    in_bc = False
    dtag: Optional[str] = None

    def flush():
        nonlocal buf
        s = "".join(buf).strip()
        if s:
            stmts.append((start_line, s))
        buf = []

    while i < n:
        ch = raw_text[i]
        nxt = raw_text[i + 1] if i + 1 < n else ""
        if not buf and not ch.isspace() and not in_lc and not in_bc:
            start_line = line
        if in_lc:
            if ch == "\n":
                in_lc = False
                buf.append("\n")
                line += 1
            i += 1
            continue
        if in_bc:
            if ch == "\n":
                line += 1
                buf.append("\n")
            if ch == "*" and nxt == "/":
                in_bc = False
                i += 2
                continue
            i += 1
            continue
        if dtag is not None:
            buf.append(ch)
            if ch == "\n":
                line += 1
            if raw_text.startswith(dtag, i):
                buf.append(dtag[1:])
                i += len(dtag)
                dtag = None
                continue
            i += 1
            continue
        if in_sq:
            buf.append(ch)
            if ch == "\n":
                line += 1
            if ch == "'" and nxt == "'":
                buf.append("'")
                i += 2
                continue
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "-" and nxt == "-":
            in_lc = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_bc = True
            i += 2
            continue
        if ch == "'":
            in_sq = True
            buf.append(ch)
            i += 1
            continue
        if ch == "$":
            m = re.match(r"\$[A-Za-z0-9_]*\$", raw_text[i:])
            if m:
                dtag = m.group(0)
                buf.append(dtag)
                i += len(dtag)
                continue
        if ch == "\n":
            line += 1
        if ch == ";":
            flush()
            i += 1
            continue
        buf.append(ch)
        i += 1
    flush()
    return stmts


def _emit(rule_id: str, file_path: str, line: int, obj: str, evidence: str) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        title=meta["title"],
        severity=meta["severity"],
        cwe=meta["cwe"],
        file_path=file_path,
        line=max(1, line),
        object_name=obj,
        evidence=evidence[:200],
        remediation=meta["remediation"],
    )


def scan_sql_text(file_path: str, raw_text: str) -> List[Finding]:
    """对单份 SQL 文本执行 8 条核心 PostgreSQL/Supabase RLS 安全规则扫描。"""
    stmts = split_statements(raw_text)
    findings: List[Finding] = []
    tables: Dict[str, Dict[str, object]] = {}
    policies_by_table: Dict[str, int] = {}

    for line, sql in stmts:
        one_line = re.sub(r"\s+", " ", sql).strip()

        # CREATE TABLE
        m_tbl = re.match(
            r"^CREATE\s+(?:UNLOGGED\s+|TEMP\s+|TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_.\"]+)\s*\((.*)\)",
            sql,
            re.IGNORECASE | re.DOTALL,
        )
        if m_tbl:
            full_tbl = _norm(m_tbl.group(1))
            body = m_tbl.group(2).lower()
            short = full_tbl.split(".")[-1]
            sensitive = any(c in body for c in _OWNERSHIP_COLS) or any(s in short for s in _SENSITIVE_NAMES)
            tables.setdefault(full_tbl, {"line": line, "sensitive": sensitive, "enabled": False, "forced": False})
            tables[full_tbl]["sensitive"] = bool(tables[full_tbl]["sensitive"]) or sensitive
            continue

        # ALTER TABLE RLS
        m_rls = re.match(
            r"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z0-9_.\"]+)\s+(ENABLE|FORCE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY\b",
            one_line,
            re.IGNORECASE,
        )
        if m_rls:
            full_tbl = _norm(m_rls.group(1))
            act = m_rls.group(2).upper()
            info = tables.setdefault(full_tbl, {"line": line, "sensitive": True, "enabled": False, "forced": False})
            if act == "ENABLE":
                info["enabled"] = True
                info["line"] = line
            elif act == "FORCE":
                info["forced"] = True
            elif act == "DISABLE":
                info["enabled"] = False
                findings.append(_emit("RLSM008", file_path, line, full_tbl, one_line))
            continue

        # CREATE POLICY
        m_pol = re.match(r'^CREATE\s+POLICY\s+("?[^"\s]+"?)\s+ON\s+([A-Za-z0-9_.\"]+)(.*)$', sql, re.IGNORECASE | re.DOTALL)
        if m_pol:
            pname = m_pol.group(1).strip('"')
            full_tbl = _norm(m_pol.group(2))
            rest = m_pol.group(3)
            policies_by_table[full_tbl] = policies_by_table.get(full_tbl, 0) + 1
            using_expr = ""
            wc_expr = ""
            m_both = re.search(r"\bUSING\s*\((.+?)\)\s+WITH\s+CHECK\s*\((.+)\)\s*$", rest, re.IGNORECASE | re.DOTALL)
            if m_both:
                using_expr, wc_expr = m_both.group(1).strip(), m_both.group(2).strip()
            else:
                m_u = re.search(r"\bUSING\s*\((.+)\)\s*$", rest, re.IGNORECASE | re.DOTALL)
                if m_u:
                    using_expr = m_u.group(1).strip()
                m_w = re.search(r"\bWITH\s+CHECK\s*\((.+)\)\s*$", rest, re.IGNORECASE | re.DOTALL)
                if m_w:
                    wc_expr = m_w.group(1).strip()

            if using_expr and _TRUTHY_RE.match(using_expr):
                findings.append(_emit("RLSM004", file_path, line, f"{full_tbl}.{pname}", f"USING ({using_expr})"))
            if wc_expr and _TRUTHY_RE.match(wc_expr):
                findings.append(_emit("RLSM005", file_path, line, f"{full_tbl}.{pname}", f"WITH CHECK ({wc_expr})"))
            if re.search(r"(user_metadata|raw_user_meta_data)", f"{using_expr} {wc_expr}", re.IGNORECASE):
                findings.append(_emit("RLSM008", file_path, line, f"{full_tbl}.{pname}", f"{using_expr} {wc_expr}".strip()))
            continue

        # SECURITY DEFINER function
        m_fn = re.match(r"^CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\s+([A-Za-z0-9_.\"]+)\s*\(", sql, re.IGNORECASE)
        if m_fn and re.search(r"\bSECURITY\s+DEFINER\b", sql, re.IGNORECASE):
            fn_name = _norm(m_fn.group(1))
            m_sp = re.search(r"\bSET\s+search_path\s*(?:=|TO)\s*([^\n;]+)", sql, re.IGNORECASE)
            if not m_sp or "public" in m_sp.group(1).lower():
                findings.append(_emit("RLSM006", file_path, line, fn_name, f"SECURITY DEFINER function '{fn_name}' missing safe SET search_path"))
            continue

        # Broad GRANT to PUBLIC / anon
        if re.search(r"^GRANT\s+.*\bTO\s+(?:[^;]*\b)?(PUBLIC|anon)\b", one_line, re.IGNORECASE):
            if re.search(r"\b(ALL|INSERT|UPDATE|DELETE|TRUNCATE|EXECUTE|CREATE)\b", one_line, re.IGNORECASE):
                findings.append(_emit("RLSM007", file_path, line, "grant", one_line))

    for tbl, info in tables.items():
        ln = int(info["line"])  # type: ignore[arg-type]
        if info["enabled"]:
            if not info["forced"]:
                findings.append(_emit("RLSM002", file_path, ln, tbl, f"ENABLE RLS without FORCE on {tbl}"))
            if policies_by_table.get(tbl, 0) == 0:
                findings.append(_emit("RLSM003", file_path, ln, tbl, f"RLS enabled on {tbl} with 0 policies"))
        elif info["sensitive"]:
            findings.append(_emit("RLSM001", file_path, ln, tbl, f"Sensitive/multi-tenant table {tbl} missing ENABLE ROW LEVEL SECURITY"))

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path, f.line, f.rule_id))
    return findings


def collect_sql_files(targets: Sequence[str]) -> List[Path]:
    files: List[Path] = []
    seen: Set[Path] = set()
    for raw in targets:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                files.append(p)
        elif p.is_dir():
            for root, _dirs, fnames in os.walk(p):
                for fn in sorted(fnames):
                    fp = Path(root) / fn
                    if fp.suffix.lower() in (".sql", ".pgsql", ".ddl"):
                        rp = fp.resolve()
                        if rp not in seen:
                            seen.add(rp)
                            files.append(fp)
    return files


def scan_paths(targets: Sequence[str]) -> Dict[str, object]:
    files = collect_sql_files(targets)
    all_findings: List[Finding] = []
    for fp in files:
        all_findings.extend(scan_sql_text(str(fp), fp.read_text(encoding="utf-8", errors="replace")))
    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path, f.line, f.rule_id))
    by_sev = {k: 0 for k in SEVERITY_ORDER}
    penalty = 0
    for f in all_findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 0)
    score = max(0, 100 - penalty)
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {
        "tool": "PostgresRLS Mini",
        "version": __version__,
        "sku": __sku__,
        "files_scanned": len(files),
        "total_findings": len(all_findings),
        "by_severity": by_sev,
        "score": score,
        "grade": grade,
        "findings": [asdict(f) for f in all_findings],
        "upgrade_note": "Need 28 rules, --emit-rls-patch auto-remediation & SARIF 2.1.0? Upgrade to PostgresRLSGuard Pro (LS-68): https://laabe-studio.pages.dev/",
    }


def render_text(report: Dict[str, object]) -> str:
    by_sev = report["by_severity"]  # type: ignore[index]
    lines = [
        f"=== PostgresRLS Mini v{__version__} ({__sku__}) ===",
        f"Files: {report['files_scanned']} | Findings: {report['total_findings']} | Score: {report['score']}/100 (Grade {report['grade']})",
        f"Severity: CRITICAL={by_sev['CRITICAL']} HIGH={by_sev['HIGH']} MEDIUM={by_sev['MEDIUM']} LOW={by_sev['LOW']}",
    ]
    findings = report["findings"]  # type: ignore[assignment]
    if findings:
        lines.append("\nFindings:")
        for f in findings:  # type: ignore[union-attr]
            lines.append(f"  [{f['severity']}] {f['rule_id']} ({f['file_path']}:{f['line']}) [{f['object_name']}] — {f['title']}")
            lines.append(f"    Evidence   : {f['evidence']}")
            lines.append(f"    Remediation: {f['remediation']}")
    else:
        lines.append("\nNo core RLS security issues detected.")
    lines.append(f"\nTip: {report['upgrade_note']}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pg_rls_mini",
        description="PostgresRLS Mini (Product38) — Free Zero-Dependency PostgreSQL / Supabase RLS Scanner",
    )
    parser.add_argument("targets", nargs="*", help="SQL files or migration directories to scan")
    parser.add_argument("-f", "--format", choices=("text", "json"), default="text")
    parser.add_argument("-o", "--output", help="Write report to output file")
    parser.add_argument("--fail-on", choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"), default="HIGH")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--version", action="version", version=f"PostgresRLS Mini {__version__} ({__sku__})")
    args = parser.parse_args(argv)

    if args.list_rules:
        for rid, meta in sorted(RULES.items()):
            print(f"{rid} [{meta['severity']:<8}] {meta['title']}")
        return 0

    if not args.targets:
        parser.error("Provide at least one SQL file/directory or use --list-rules.")

    try:
        report = scan_paths(args.targets)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    out = json.dumps(report, indent=2) if args.format == "json" else render_text(report)
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)

    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in report["findings"]):  # type: ignore[index]
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
