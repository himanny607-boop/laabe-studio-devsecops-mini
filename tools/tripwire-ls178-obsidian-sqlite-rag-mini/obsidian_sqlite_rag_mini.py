#!/usr/bin/env python3
"""ObsidianSQLiteRAG Mini (MIT Open-Source Mini Validator — Zero Third-Party Dependencies)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

VERSION = "1.0.0"
SEVERITY_PENALTY = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

# (rule_id, severity, title, remediation, regex)
RULES = [
    ('ORGM001', 'CRITICAL', 'SQL interpolation in FTS5 MATCH query', 'Use parameterized ? bindings for FTS5 MATCH.', 'execute\\s*\\(\\s*f?[\'\\"][^\'\\"]*MATCH\\s+[\'\\"]?\\s*(?:\\+|%|\\{)'),
    ('ORGM002', 'HIGH', 'SQLite FTS5 table missing unicode61 tokenizer', "Add tokenize='unicode61 remove_diacritics 2' to FTS5 virtual table.", 'USING\\s+fts5\\s*\\((?![^)]*tokenize\\s*=)[^)]*\\)'),
    ('ORGM003', 'CRITICAL', 'Path traversal guard disabled on Obsidian vault', 'Resolve paths and verify target.is_relative_to(vault_root).', 'allow_path_traversal\\s*[:=]\\s*(?:True|true)'),
    ('ORGM004', 'HIGH', 'Symlink crawl enabled across vault notes', 'Set followlinks=False and skip symlinks.', 'followlinks\\s*=\\s*True|follow_symlinks\\s*[:=]\\s*(?:True|true)'),
    ('ORGM005', 'HIGH', 'Frontmatter private:true opt-out notes ignored', 'Skip notes marked private: true or rag_exclude: true.', 'ignore_private_frontmatter\\s*[:=]\\s*(?:True|true)'),
    ('ORGM006', 'CRITICAL', 'Local RAG bridge bound to 0.0.0.0 public interface', 'Bind private vault bridge strictly to 127.0.0.1.', '(?:host|bind_addr)\\s*[:=]\\s*[\'\\"]0\\.0\\.0\\.0[\'\\"]'),
    ('ORGM007', 'CRITICAL', 'PII and secret redaction disabled before retrieval', 'Enable redact_secrets=True before passing excerpts to LLMs.', 'redact_secrets\\s*[:=]\\s*(?:False|false)'),
    ('ORGM008', 'MEDIUM', 'SQLite WAL concurrency mode disabled', 'Enable PRAGMA journal_mode=WAL and busy_timeout=5000.', 'journal_mode\\s*=\\s*(?:DELETE|MEMORY|OFF)')
]


def scan_text(text: str, filename: str = "<input>") -> List[Dict]:
    findings: List[Dict] = []
    lines = text.splitlines()
    for rid, sev, title, rem, pat in RULES:
        rx = re.compile(pat, re.IGNORECASE)
        hit_line = None
        for idx, line in enumerate(lines, start=1):
            if rx.search(line):
                hit_line = idx
                break
        if hit_line is None and rx.search(text):
            hit_line = 1
        if hit_line is not None:
            findings.append(
                {
                    "rule_id": rid,
                    "severity": sev,
                    "title": title,
                    "file": filename,
                    "line": hit_line,
                    "remediation": rem,
                }
            )
    return findings


def score_findings(findings: List[Dict]) -> int:
    return max(0, 100 - sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in findings))


def audit_target(target: Path) -> Dict:
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file() and p.suffix in (".py", ".ts", ".js", ".json", ".yml", ".yaml"))
    findings: List[Dict] = []
    for f in files:
        findings.extend(scan_text(f.read_text(encoding="utf-8", errors="ignore"), f.name))
    sc = score_findings(findings)
    grade = "A" if sc >= 90 else "B" if sc >= 75 else "C" if sc >= 60 else "F"
    return {
        "tool": "ObsidianSQLiteRAG Mini",
        "version": VERSION,
        "rules_total": len(RULES),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "score": sc,
        "grade": grade,
        "findings": findings,
    }


def sanitize_fts5_query(raw: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9_\u4e00-\u9fff]+", raw)
    return " AND ".join(f'"{t}"' for t in tokens[:10])



def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="ObsidianSQLiteRAG Mini")
    ap.add_argument("target", nargs="?", help="File or directory to validate")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="NONE")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "title": r[2], "remediation": r[3]} for r in RULES], indent=2))
        return 0
    if not args.target:
        ap.error("Provide a target path or --list-rules.")
    rep = audit_target(Path(args.target))
    print(json.dumps(rep, indent=2))
    if args.fail_on != "NONE":
        order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        th = order.index(args.fail_on)
        if any(order.index(f["severity"]) >= th for f in rep["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
