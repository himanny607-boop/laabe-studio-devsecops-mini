#!/usr/bin/env python3
"""PgvectorRAG Mini (MIT) — 8-rule PostgreSQL + pgvector HNSW/RLS/CostGuard checker."""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

RULES = {
    "PGVM001": ("CRITICAL", "Missing HNSW or IVFFlat vector index declaration."),
    "PGVM002": ("HIGH", "Float32 vector(>2000 dims) exceeds HNSW 2000-dim ceiling; use halfvec."),
    "PGVM003": ("HIGH", "HNSW m outside [8..64] or ef_construction < max(64, 2*m)."),
    "PGVM004": ("HIGH", "ANN ORDER BY vector distance query missing LIMIT clause."),
    "PGVM005": ("CRITICAL", "RAG chunks table missing ENABLE ROW LEVEL SECURITY."),
    "PGVM006": ("CRITICAL", "Permissive RLS policy USING (true) leaks cross-tenant vectors."),
    "PGVM007": ("CRITICAL", "Unparameterized ${...} SQL interpolation detected."),
    "PGVM008": ("CRITICAL", "Hardcoded PostgreSQL password in connection URI."),
}


def estimate_hnsw_gb(vectors: int, dims: int, quantization: str = "halfvec", m: int = 16) -> float:
    q = quantization.lower()
    if q == "vector":
        b = dims * 4
    elif q == "halfvec":
        b = dims * 2
    elif q == "bit":
        b = max(1, math.ceil(dims / 8))
    else:
        raise ValueError(f"Unsupported quantization: {quantization}")
    return round((vectors * (b + m * 16) * 1.15) / (1024 ** 3), 4)


def audit_pgvector_sql(sql: str) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []

    def add(rid: str, msg: str) -> None:
        findings.append({"rule_id": rid, "severity": RULES[rid][0], "message": msg})

    low = sql.lower()
    has_hnsw = bool(re.search(r"(?i)using\s+hnsw\b", sql))
    has_ivf = bool(re.search(r"(?i)using\s+ivfflat\b", sql))
    if not has_hnsw and not has_ivf:
        add("PGVM001", "Missing HNSW or IVFFlat vector index.")

    for m in re.finditer(r"(?i)\bvector\s*\(\s*(\d+)\s*\)", sql):
        if int(m.group(1)) > 2000:
            add("PGVM002", f"Float32 vector({m.group(1)}) exceeds 2000-dim HNSW limit.")

    if has_hnsw:
        mm = re.search(r"(?i)\bm\s*=\s*(\d+)", sql)
        efm = re.search(r"(?i)\bef_construction\s*=\s*(\d+)", sql)
        mv = int(mm.group(1)) if mm else 16
        efv = int(efm.group(1)) if efm else 64
        if mv < 8 or mv > 64 or efv < max(64, 2 * mv):
            add("PGVM003", f"Unsafe HNSW parameters m={mv}, ef_construction={efv}.")

    for m in re.finditer(r"(?is)select\b[^;]*order\s+by\b[^;]*(<=>|<->|<#>)[^;]*;", sql):
        if not re.search(r"(?i)\blimit\s+\d+", m.group(0)):
            add("PGVM004", "ANN query missing LIMIT clause.")

    if "create table" in low and "enable row level security" not in low:
        add("PGVM005", "RAG table missing ENABLE ROW LEVEL SECURITY.")
    if re.search(r"(?i)create\s+policy\b[^;]*using\s*\(\s*true\s*\)", sql):
        add("PGVM006", "Permissive RLS USING (true) detected.")
    if re.search(r"\$\{[a-zA-Z0-9_.]+\}", sql):
        add("PGVM007", "Unparameterized ${...} interpolation in SQL.")
    if re.search(r"(?i)postgres(?:ql)?://[^/\s:@]+:[^/\s@]+@", sql):
        add("PGVM008", "Hardcoded PostgreSQL password in URI.")

    return {
        "tool": "PgvectorRAG Mini (MIT)",
        "status": "PASS" if not findings else "FAIL",
        "finding_count": len(findings),
        "findings": findings,
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PgvectorRAG Mini — MIT companion for LS-156 ($24)")
    ap.add_argument("sql_file", nargs="?", help="Path to SQL file")
    ap.add_argument("--list-rules", action="store_true")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": k, "severity": v[0], "description": v[1]} for k, v in RULES.items()], indent=2))
        return 0
    if not args.sql_file:
        ap.error("Provide SQL file or --list-rules")
    res = audit_pgvector_sql(Path(args.sql_file).read_text(encoding="utf-8"))
    print(json.dumps(res, indent=2))
    return 0 if res["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
