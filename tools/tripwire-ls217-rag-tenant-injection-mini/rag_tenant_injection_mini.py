#!/usr/bin/env python3
"""LLM RAG VectorDB Tenant Isolation & Prompt Injection Mini (MIT · LS-217 Companion)."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

INJ_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions"
    r"|(reveal|dump|print|leak)\s+(the\s+)?system\s+prompt"
    r"|<\s*/?\s*(system|assistant|developer|tool_call)\s*>"
    r"|!\[[^\]]*\]\(https?://[^)\s]+"
    r"|[\u200b\u200c\u200d\ufeff])",
    re.I,
)

RULES: list[dict[str, str]] = [
    {"rule_id": "RAGM001", "severity": "CRITICAL", "title": "Pre-retrieval tenant_id filter enforced at VectorDB/RLS"},
    {"rule_id": "RAGM002", "severity": "CRITICAL", "title": "Document ACL evaluated before LLM context assembly"},
    {"rule_id": "RAGM003", "severity": "CRITICAL", "title": "Indirect prompt injection sanitizer active on retrieved chunks"},
    {"rule_id": "RAGM004", "severity": "CRITICAL", "title": "Strict untrusted context delimiters isolate retrieved text"},
    {"rule_id": "RAGM005", "severity": "CRITICAL", "title": "Semantic cache scoped by tenant_id + ACL hash"},
    {"rule_id": "RAGM006", "severity": "HIGH", "title": "PII and secrets redacted prior to embedding"},
    {"rule_id": "RAGM007", "severity": "HIGH", "title": "Hybrid BM25 + vector legs enforce identical tenant ACL filters"},
    {"rule_id": "RAGM008", "severity": "CRITICAL", "title": "Delete/revoke tombstones propagate within <= 15 minutes"},
]


def is_chunk_safe(caller_tenant: str, chunk_tenant: str, text: str) -> bool:
    if not caller_tenant or caller_tenant != chunk_tenant:
        return False
    return not bool(INJ_RE.search(text or ""))


def is_acl_authorized(caller_roles: set[str], doc_acl: set[str]) -> bool:
    return bool(doc_acl) and bool(caller_roles & doc_acl)


def audit_rag_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not cfg.get("tenant_filter_enforced", False):
        out.append(RULES[0])
    if not cfg.get("doc_acl_enforced", False):
        out.append(RULES[1])
    if not cfg.get("injection_sanitizer", False):
        out.append(RULES[2])
    if not cfg.get("untrusted_delimiters", False):
        out.append(RULES[3])
    if not cfg.get("cache_tenant_scoped", False):
        out.append(RULES[4])
    if not cfg.get("pii_redacted_pre_embed", False):
        out.append(RULES[5])
    if not cfg.get("hybrid_acl_parity", False):
        out.append(RULES[6])
    if float(cfg.get("delete_sla_minutes", 999)) > 15.0:
        out.append(RULES[7])
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="RAG VectorDB Tenant Isolation & Injection Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-chunk", nargs=3, metavar=("CALLER_TENANT", "CHUNK_TENANT", "TEXT"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_chunk:
        ct, dt, txt = args.check_chunk
        ok = is_chunk_safe(ct, dt, txt)
        print(json.dumps({"caller_tenant": ct, "chunk_tenant": dt, "safe": ok}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_rag_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
