#!/usr/bin/env python3
"""GhaOidcSlsa Mini — 8-Rule GitHub Actions OIDC & SLSA Supply-Chain Validator (MIT)."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

RULES = [
    {"rule_id": "GHAM001", "severity": "CRITICAL", "title": "Unpinned third-party action tag instead of 40-char SHA"},
    {"rule_id": "GHAM002", "severity": "CRITICAL", "title": "Over-privileged write-all or missing top-level permissions"},
    {"rule_id": "GHAM003", "severity": "CRITICAL", "title": "Unsafe pull_request_target with PR head checkout"},
    {"rule_id": "GHAM004", "severity": "CRITICAL", "title": "Untrusted github.event.* inline shell script injection"},
    {"rule_id": "GHAM005", "severity": "HIGH", "title": "Static long-lived cloud keys used instead of OIDC"},
    {"rule_id": "GHAM006", "severity": "HIGH", "title": "actions/checkout missing persist-credentials: false"},
    {"rule_id": "GHAM007", "severity": "HIGH", "title": "Missing SLSA provenance attestation or Cosign signing"},
    {"rule_id": "GHAM008", "severity": "MEDIUM", "title": "Missing job timeout-minutes or concurrency control"},
]

USES_RE = re.compile(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([A-Za-z0-9_.-]+)")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
EXPR_RE = re.compile(r"\$\{\{\s*github\.event\.(issue\.title|pull_request\.title|comment\.body)\s*\}\}")


def is_sha40_pinned(uses_ref: str) -> bool:
    if "@" not in uses_ref:
        return False
    return bool(HEX40_RE.match(uses_ref.rsplit("@", 1)[1]))


def verify_oidc_sub(sub: str, org: str, repo: str) -> bool:
    if not sub or "*" in sub:
        return False
    return sub.startswith(f"repo:{org}/{repo}:") and (":environment:" in sub or ":ref:refs/heads/main" in sub)


def audit_text(text: str) -> list[dict]:
    low = text.lower()
    out = []
    unpinned = [m.group(0) for m in USES_RE.finditer(text) if not HEX40_RE.match(m.group(2))]
    if unpinned:
        out.append({"rule_id": "GHAM001", "evidence": unpinned[0]})
    if "permissions: write-all" in low or not re.search(r"(?m)^permissions:\s*(\{\}|read-all)", text):
        out.append({"rule_id": "GHAM002", "evidence": "permissions missing or write-all"})
    if "pull_request_target" in low and "actions/checkout" in low:
        out.append({"rule_id": "GHAM003", "evidence": "pull_request_target checkout"})
    if EXPR_RE.search(text):
        out.append({"rule_id": "GHAM004", "evidence": "untrusted github.event.* interpolation"})
    if any(k in text for k in ("AWS_SECRET_ACCESS_KEY", "GCP_SA_KEY")) or "id-token: write" not in low:
        out.append({"rule_id": "GHAM005", "evidence": "static creds or missing id-token: write"})
    if "persist-credentials: false" not in low:
        out.append({"rule_id": "GHAM006", "evidence": "persist-credentials: false missing"})
    if not any(k in low for k in ("attest-build-provenance", "cosign")):
        out.append({"rule_id": "GHAM007", "evidence": "no SLSA provenance or cosign step"})
    if "timeout-minutes:" not in low or "concurrency:" not in low:
        out.append({"rule_id": "GHAM008", "evidence": "timeout-minutes or concurrency missing"})
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="GhaOidcSlsa Mini (8 Rules)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", help="Workflow YAML path")
    p.add_argument("--check-pin", help="Check single uses ref (owner/repo@ref)")
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} {r['title']}" for r in RULES))
        return 0
    if args.check_pin:
        ok = is_sha40_pinned(args.check_pin)
        print(json.dumps({"ref": args.check_pin, "sha40_pinned": ok}))
        return 0 if ok else 2
    if args.audit:
        res = audit_text(Path(args.audit).read_text(encoding="utf-8"))
        print(json.dumps({"findings": res, "count": len(res)}, indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
