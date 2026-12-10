#!/usr/bin/env python3
"""
PostgresRLS Mini (Product 52) — Free Zero-Dependency PostgreSQL Multi-Tenant RLS & pg_hba.conf Scanner
MIT License | QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/

Core 8 Rules (PGRM001-PGRM008):
  PGRM001 [CRITICAL] Multi-tenant table missing ENABLE ROW LEVEL SECURITY
  PGRM002 [HIGH]     RLS-enabled table missing FORCE ROW LEVEL SECURITY
  PGRM003 [CRITICAL] Overly permissive RLS policy USING (true) or WITH CHECK (true)
  PGRM004 [CRITICAL] Plaintext PII column (ssn/credit_card/passport/password/email) without encryption/masking
  PGRM005 [CRITICAL] Role granted SUPERUSER or BYPASSRLS privilege
  PGRM006 [CRITICAL] pg_hba.conf allows trust, md5, or plaintext password authentication
  PGRM007 [CRITICAL] pg_hba.conf exposes non-SSL host/hostnossl to 0.0.0.0/0 or ::/0
  PGRM008 [HIGH]     postgresql.conf disables SSL (ssl = off) or leaks PII via log_statement = 'all'

Need all 30 rules (PGR001-PGR030), custom --policy, Executive HTML & SARIF 2.1.0?
  -> LS-109 PostgresRLSAndPIIVaultGuard Pro ($89 one-time)
  -> LS-100 100th Centennial 800-SKU Enterprise 200-Seat Crown Suite ($699 = $3.50/seat)
  -> https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__version__ = "1.0.0"
__sku__ = "Product52"

SEVERITY_ORDER: Dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_PENALTY: Dict[str, int] = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2, "INFO": 0}

TENANT_COLS = {"tenant_id", "org_id", "organization_id", "account_id", "workspace_id"}
PII_KEYWORDS = ("ssn", "credit_card", "card_number", "passport", "password", "email", "phone", "tax_id")


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    title: str
    severity: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "remediation": self.remediation,
        }


@dataclass
class MiniFinding:
    rule_id: str
    title: str
    severity: str
    message: str
    file_path: str
    line: int
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "remediation": self.remediation,
        }


RULES: List[MiniRule] = [
    MiniRule("PGRM001", "Multi-Tenant Table Missing ENABLE ROW LEVEL SECURITY", "CRITICAL",
             "Add `ALTER TABLE <table> ENABLE ROW LEVEL SECURITY;` in the migration."),
    MiniRule("PGRM002", "RLS Table Missing FORCE ROW LEVEL SECURITY", "HIGH",
             "Add `ALTER TABLE <table> FORCE ROW LEVEL SECURITY;` so table owners cannot bypass RLS."),
    MiniRule("PGRM003", "Overly Permissive RLS Policy USING(true) or WITH CHECK(true)", "CRITICAL",
             "Bind policy predicate to `tenant_id = current_setting('app.current_tenant', true)::uuid`."),
    MiniRule("PGRM004", "Plaintext PII Column Without Encryption or Masking", "CRITICAL",
             "Encrypt sensitive PII columns as `bytea`, tokenize via vault, or apply `SECURITY LABEL FOR anon`."),
    MiniRule("PGRM005", "Role Granted SUPERUSER or BYPASSRLS Privilege", "CRITICAL",
             "Set `NOSUPERUSER NOBYPASSRLS` on all application and ETL database roles."),
    MiniRule("PGRM006", "pg_hba.conf Uses trust, md5, or Plaintext password Authentication", "CRITICAL",
             "Replace weak auth methods with `scram-sha-256` or mutual TLS `cert` (or `peer` for local Unix sockets)."),
    MiniRule("PGRM007", "pg_hba.conf Exposes Non-SSL host/hostnossl to 0.0.0.0/0 or ::/0", "CRITICAL",
             "Enforce `hostssl` scoped to private subnets and `reject` all `hostnossl` traffic."),
    MiniRule("PGRM008", "postgresql.conf Disables SSL or Sets log_statement = 'all'", "HIGH",
             "Set `ssl = on`, `ssl_min_protocol_version = 'TLSv1.2'`, and `log_statement = 'ddl'` to prevent PII log leaks."),
]

RULE_MAP: Dict[str, MiniRule] = {r.rule_id: r for r in RULES}


def _emit(findings: List[MiniFinding], rule_id: str, file_path: str, line: int, message: str) -> None:
    r = RULE_MAP[rule_id]
    findings.append(
        MiniFinding(
            rule_id=r.rule_id,
            title=r.title,
            severity=r.severity,
            message=message,
            file_path=file_path,
            line=max(1, line),
            remediation=r.remediation,
        )
    )


def _extract_paren(text: str, start: int) -> str:
    depth = 0
    in_s = False
    for i in range(start, len(text)):
        c = text[i]
        if c == "'":
            in_s = not in_s
        elif not in_s:
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return text[start + 1:i]
    return text[start + 1:]


def _split_statements(sql: str) -> List[Tuple[str, int]]:
    out: List[Tuple[str, int]] = []
    buf: List[str] = []
    in_s = False
    line = 1
    start_line = 1
    has_tok = False
    for ch in sql:
        if ch == "\n":
            line += 1
        if ch == "'":
            in_s = not in_s
        if not has_tok and not ch.isspace():
            start_line = line
            has_tok = True
        if ch == ";" and not in_s:
            s = "".join(buf).strip()
            if s:
                out.append((s, start_line))
            buf = []
            has_tok = False
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        out.append((tail, start_line))
    return out


def scan_sql(file_path: str, content: str) -> List[MiniFinding]:
    findings: List[MiniFinding] = []
    tables: Dict[str, Dict[str, Any]] = {}
    masked_cols: set[Tuple[str, str]] = set()

    for stmt, start_line in _split_statements(content):
        eff = "\n".join(ln for ln in stmt.splitlines() if not ln.lstrip().startswith("--")).strip()
        if not eff:
            continue

        # CREATE TABLE
        mt = re.match(r"CREATE\s+(?:UNLOGGED\s+|TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_.\"]+)", eff, re.IGNORECASE)
        if mt:
            tname = mt.group(1).split(".")[-1].strip('"').lower()
            cols: List[Tuple[str, str, int, bool]] = []
            ppos = eff.find("(")
            if ppos != -1:
                body = _extract_paren(eff, ppos)
                for raw_col in body.split(","):
                    rc = raw_col.strip()
                    if not rc:
                        continue
                    has_hint = bool(re.search(r"(encrypted|vault|masked|tokenized|bytea|kms)", rc, re.IGNORECASE))
                    code = re.sub(r"--[^\n]*", "", rc).strip()
                    if not code:
                        continue
                    toks = code.split()
                    if len(toks) >= 2 and toks[0].upper() not in {"PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT"}:
                        cname = toks[0].strip('"').lower()
                        ctype = toks[1].lower()
                        is_safe = ctype == "bytea" or has_hint or cname.endswith(("_enc", "_encrypted", "_hash", "_token", "_masked", "_vault_id"))
                        cols.append((cname, ctype, start_line, is_safe))
            tables[tname] = {"line": start_line, "cols": cols, "rls_enabled": False, "rls_forced": False}
            continue

        # ALTER TABLE ... ROW LEVEL SECURITY
        mr = re.match(r"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_.\"]+)\s+(ENABLE|FORCE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY", eff, re.IGNORECASE)
        if mr:
            tname = mr.group(1).split(".")[-1].strip('"').lower()
            act = mr.group(2).upper()
            tbl = tables.setdefault(tname, {"line": start_line, "cols": [], "rls_enabled": False, "rls_forced": False})
            if act == "ENABLE":
                tbl["rls_enabled"] = True
            elif act == "FORCE":
                tbl["rls_forced"] = True
            elif act == "DISABLE":
                tbl["rls_enabled"] = False
            continue

        # SECURITY LABEL FOR anon ON COLUMN
        ms = re.match(r"SECURITY\s+LABEL\s+FOR\s+anon\s+ON\s+COLUMN\s+([A-Za-z0-9_.\"]+)", eff, re.IGNORECASE)
        if ms:
            parts = [p.strip('"').lower() for p in ms.group(1).split(".")]
            if len(parts) >= 2:
                masked_cols.add((parts[-2], parts[-1]))
            continue

        # CREATE POLICY
        mp = re.match(r"CREATE\s+POLICY\s+([A-Za-z0-9_\"]+)\s+ON\s+([A-Za-z0-9_.\"]+)(.*)", eff, re.IGNORECASE | re.DOTALL)
        if mp:
            pname = mp.group(1).strip('"')
            tname = mp.group(2).split(".")[-1].strip('"').lower()
            rest = mp.group(3)
            for clause in ("USING", r"WITH\s+CHECK"):
                mc = re.search(rf"\b{clause}\s*\(", rest, re.IGNORECASE)
                if mc:
                    expr = _extract_paren(rest, mc.end() - 1)
                    norm = re.sub(r"[\s()]+", "", expr).lower()
                    if norm in {"true", "1=1", "true=true"}:
                        _emit(findings, "PGRM003", file_path, start_line,
                              f"RLS policy '{pname}' on '{tname}' evaluates to constant TRUE ({expr.strip()}).")
                        break
            continue

        # CREATE/ALTER ROLE or USER
        mrl = re.match(r"(?:CREATE|ALTER)\s+(?:ROLE|USER)\s+([A-Za-z0-9_\"]+)(.*)", eff, re.IGNORECASE | re.DOTALL)
        if mrl:
            rname = mrl.group(1).strip('"').lower()
            rest = mrl.group(2)
            has_su = bool(re.search(r"\bSUPERUSER\b", rest, re.IGNORECASE)) and not bool(re.search(r"\bNOSUPERUSER\b", rest, re.IGNORECASE))
            has_brls = bool(re.search(r"\bBYPASSRLS\b", rest, re.IGNORECASE)) and not bool(re.search(r"\bNOBYPASSRLS\b", rest, re.IGNORECASE))
            if has_su or has_brls:
                privs = [p for p, ok in [("SUPERUSER", has_su), ("BYPASSRLS", has_brls)] if ok]
                _emit(findings, "PGRM005", file_path, start_line,
                      f"Role '{rname}' granted dangerous privilege(s): {', '.join(privs)}.")

    # 汇总表级 RLS 与 PII 规则
    for tname, info in tables.items():
        if tname in {"schema_migrations", "flyway_schema_history"}:
            continue
        col_names = {c[0] for c in info["cols"]}
        if col_names & TENANT_COLS:
            if not info["rls_enabled"]:
                _emit(findings, "PGRM001", file_path, info["line"],
                      f"Multi-tenant table '{tname}' missing ENABLE ROW LEVEL SECURITY.")
            elif not info["rls_forced"]:
                _emit(findings, "PGRM002", file_path, info["line"],
                      f"Multi-tenant table '{tname}' enables RLS without FORCE ROW LEVEL SECURITY.")
        for cname, ctype, cline, is_safe in info["cols"]:
            if is_safe or (tname, cname) in masked_cols:
                continue
            if any(kw in cname for kw in PII_KEYWORDS):
                _emit(findings, "PGRM004", file_path, cline,
                      f"Plaintext PII column '{tname}.{cname}' ({ctype}) lacks encryption or masking protection.")

    return findings


def scan_pg_hba(file_path: str, content: str) -> List[MiniFinding]:
    findings: List[MiniFinding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        clean = line.split("#", 1)[0].strip()
        if not clean:
            continue
        toks = clean.split()
        if len(toks) < 4:
            continue
        ctype = toks[0].lower()
        if ctype not in {"local", "host", "hostssl", "hostnossl"}:
            continue
        if ctype == "local":
            addr = "local"
            method = toks[3].lower()
        else:
            if len(toks) < 5:
                continue
            addr = toks[3]
            method = toks[4].lower()

        if method in {"trust", "md5", "password"}:
            _emit(findings, "PGRM006", file_path, idx,
                  f"pg_hba.conf uses weak authentication method '{method}' for {ctype} {toks[1]}/{toks[2]}.")
        if ctype in {"host", "hostnossl"} and addr in {"0.0.0.0/0", "::/0", "all"} and method != "reject":
            _emit(findings, "PGRM007", file_path, idx,
                  f"pg_hba.conf exposes unencrypted '{ctype}' to unrestricted address '{addr}'.")
    return findings


def scan_postgresql_conf(file_path: str, content: str) -> List[MiniFinding]:
    findings: List[MiniFinding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        clean = line.split("#", 1)[0].strip()
        if "=" not in clean:
            continue
        k, v = [p.strip() for p in clean.split("=", 1)]
        kl = k.lower()
        vl = v.strip("'").strip('"').lower()
        if kl == "ssl" and vl in {"off", "false", "0", "no"}:
            _emit(findings, "PGRM008", file_path, idx, "postgresql.conf disables SSL (`ssl = off`).")
        elif kl == "log_statement" and vl == "all":
            _emit(findings, "PGRM008", file_path, idx, "postgresql.conf sets `log_statement = 'all'`, risking plaintext PII leakage into logs.")
    return findings


def discover_files(targets: List[Path]) -> List[Path]:
    found: List[Path] = []
    for t in targets:
        if t.is_file():
            found.append(t)
        elif t.is_dir():
            for p in sorted(t.rglob("*")):
                if p.is_file() and (p.suffix.lower() in {".sql", ".conf"} or "pg_hba" in p.name.lower() or "postgresql" in p.name.lower()):
                    if not any(part.startswith(".") or part == "__pycache__" for part in p.parts):
                        found.append(p)
    seen = set()
    uniq: List[Path] = []
    for p in found:
        if str(p) not in seen:
            seen.add(str(p))
            uniq.append(p)
    return uniq


def scan_paths(targets: List[Path], fail_on: str = "HIGH") -> Dict[str, Any]:
    files = discover_files(targets)
    all_findings: List[MiniFinding] = []
    for fp in files:
        try:
            content = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lname = fp.name.lower()
        if fp.suffix.lower() == ".sql":
            all_findings.extend(scan_sql(str(fp), content))
        elif "pg_hba" in lname or re.search(r"^\s*(?:hostssl|hostnossl|host|local)\s+\S+\s+\S+\s+\S+", content, re.MULTILINE):
            all_findings.extend(scan_pg_hba(str(fp), content))
        else:
            all_findings.extend(scan_postgresql_conf(str(fp), content))

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.file_path, f.line))
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in all_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 0)
    score = max(0.0, 100.0 - float(penalty))
    grade = "A+" if score >= 95 else ("A" if score >= 88 else ("B" if score >= 75 else ("C" if score >= 60 else ("D" if score >= 40 else "F"))))
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)
    status = "FAIL" if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in all_findings) else "PASS"

    return {
        "sku": __sku__,
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": round(score, 2),
        "grade": grade,
        "status": status,
        "severity_counts": counts,
        "findings": [f.to_dict() for f in all_findings],
        "upgrade_paths": {
            "solo_pro": "LS-109 PostgresRLSAndPIIVaultGuard Pro ($89) — 30 rules (PGR001-PGR030), --policy, HTML & SARIF 2.1.0",
            "enterprise_200_seat": "LS-100 100th Centennial 800-SKU Enterprise 200-Seat Crown Suite ($699 = $3.50/seat)",
            "website": "https://laabe-studio.pages.dev/",
        },
    }


def render_text(report: Dict[str, Any]) -> str:
    lines = [
        "=" * 78,
        f"PostgresRLS Mini ({report['sku']}) v{report['version']} — Free Zero-Dep RLS & pg_hba Scanner",
        "=" * 78,
        f"Status: {report['status']} | Score: {report['score']:.1f}/100 (Grade {report['grade']}) | Files: {report['files_scanned']}",
        f"Findings: {len(report['findings'])} (CRITICAL={report['severity_counts']['CRITICAL']}, HIGH={report['severity_counts']['HIGH']})",
        "-" * 78,
    ]
    if not report["findings"]:
        lines.append("PASS — Zero core PostgreSQL RLS or pg_hba.conf violations detected.")
    else:
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"[{i:02d}] [{f['severity']}] {f['rule_id']} ({f['file_path']}:{f['line']}) — {f['title']}")
            lines.append(f"     Detail: {f['message']}")
            lines.append(f"     Fix   : {f['remediation']}")
    lines.extend([
        "-" * 78,
        "Upgrade to LS-109 PostgresRLSAndPIIVaultGuard Pro ($89, 30 rules + SARIF 2.1.0)",
        "or LS-100 Enterprise 200-Seat Crown Suite ($699) -> https://laabe-studio.pages.dev/",
        "=" * 78,
    ])
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# PostgresRLS Mini (`{report['sku']}`) Scan Report",
        "",
        f"- **Status**: `{report['status']}` | **Score**: **{report['score']:.1f}/100** (`Grade {report['grade']}`)",
        f"- **Files Scanned**: `{report['files_scanned']}` | **Findings**: `{len(report['findings'])}`",
        "",
    ]
    if not report["findings"]:
        lines.append("PASS — Zero core PostgreSQL RLS or pg_hba.conf violations detected.")
    else:
        lines.extend([
            "| # | Severity | Rule | Location | Message |",
            "| :---: | :---: | :--- | :--- | :--- |",
        ])
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"| {i} | **{f['severity']}** | `{f['rule_id']}` | `{f['file_path']}:{f['line']}` | {f['message']} |")
    lines.append("")
    lines.append("> Need 30 full PostgreSQL rules (`PGR001`–`PGR030`), `--policy`, HTML & **SARIF 2.1.0**? Upgrade to **LS-109 ($89)** or **LS-100 200-Seat Enterprise Crown Suite ($699)** at https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="postgres_rls_mini.py",
        description="PostgresRLS Mini (Product 52) — Free Zero-Dependency PostgreSQL RLS & pg_hba.conf Scanner",
    )
    p.add_argument("targets", nargs="*", help="PostgreSQL .sql migrations, pg_hba.conf, or postgresql.conf files/directories.")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", help="Write report to file instead of stdout.")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core rules (PGRM001-PGRM008).")
    p.add_argument("--version", action="store_true", help="Print version.")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        sys.stdout.write(f"PostgresRLS Mini ({__sku__}) v{__version__}\n")
        return 0
    if args.list_rules:
        if args.format == "json":
            sys.stdout.write(json.dumps([r.to_dict() for r in RULES], indent=2) + "\n")
        else:
            for r in RULES:
                sys.stdout.write(f"{r.rule_id} [{r.severity:<8}] {r.title}\n")
        return 0
    if not args.targets:
        parser.error("Provide at least one .sql or .conf target (or use --list-rules / --version).")

    report = scan_paths([Path(t) for t in args.targets], fail_on=args.fail_on)
    if args.format == "json":
        out = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        out = render_markdown(report)
    else:
        out = render_text(report)

    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    return 1 if report["status"] == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
