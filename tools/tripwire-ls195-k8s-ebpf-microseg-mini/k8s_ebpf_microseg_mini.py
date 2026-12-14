#!/usr/bin/env python3
"""K8sEbpfMicroSeg Mini (MIT) — 8-rule K8s Multi-Tenant NetworkPolicy & Cilium eBPF validator."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

VERSION = "1.0.0"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str


RULES: tuple[Rule, ...] = (
    Rule("K8EM001", "CRITICAL", "Missing default-deny-all Ingress/Egress NetworkPolicy"),
    Rule("K8EM002", "CRITICAL", "Wildcard open ingress from: [{}] allows all cluster pods"),
    Rule("K8EM003", "CRITICAL", "Cloud metadata IP 169.254.169.254/32 not excluded from egress"),
    Rule("K8EM004", "CRITICAL", "Cross-tenant wildcard namespaceSelector: {} detected"),
    Rule("K8EM005", "CRITICAL", "Cilium toEntities: [world] or fromEntities: [all] blanket rule"),
    Rule("K8EM006", "CRITICAL", "hostNetwork: true or hostPort bypasses CNI NetworkPolicy"),
    Rule("K8EM007", "CRITICAL", "Cilium policyAuditMode: true left enabled in production"),
    Rule("K8EM008", "HIGH", "Plaintext sensitive port (22/23/2375/6379/9200/27017) exposed"),
)


def audit_text(content: str) -> list[dict]:
    findings: list[dict] = []
    low = content.lower()
    checks = [
        ("K8EM001", not bool(re.search(r"default-deny-all|default-deny-ingress", low))),
        ("K8EM002", bool(re.search(r"from:\s*\[\s*\{\s*\}\s*\]", content))),
        ("K8EM003", "169.254.169.254/32" not in content or bool(re.search(r"allow_metadata:\s*true", low))),
        ("K8EM004", bool(re.search(r"namespaceSelector:\s*\{\s*\}", content))),
        ("K8EM005", bool(re.search(r"toEntities:\s*\[?[^\n]*world|fromEntities:\s*\[?[^\n]*\ball\b", content, re.IGNORECASE))),
        ("K8EM006", bool(re.search(r"hostNetwork:\s*true|hostPort:\s*\d+", content, re.IGNORECASE))),
        ("K8EM007", bool(re.search(r"policyAuditMode:\s*true|policy-audit-mode:\s*true", content, re.IGNORECASE))),
        ("K8EM008", bool(re.search(r"port:\s*[\"']?(22|23|2375|6379|9200|27017)[\"']?\b", content))),
    ]
    rmap = {r.rule_id: r for r in RULES}
    for rid, triggered in checks:
        if triggered:
            r = rmap[rid]
            findings.append({"rule_id": r.rule_id, "severity": r.severity, "title": r.title})
    return findings


def generate_default_deny(tenant: str, port: int = 8443) -> str:
    clean = re.sub(r"[^a-z0-9-]", "-", tenant.lower()).strip("-") or "tenant-alpha"
    return (
        f"apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n"
        f"  name: default-deny-all\n  namespace: {clean}\nspec:\n"
        f"  podSelector: {{}}\n  policyTypes: [Ingress, Egress]\n  ingress: []\n  egress: []\n"
        f"# Scoped service port: {port} | Deny 169.254.169.254/32\n"
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="K8sEbpfMicroSeg Mini (MIT)")
    ap.add_argument("target", nargs="?")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--generate-policy", metavar="TENANT")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2) if args.format == "json" else "\n".join(f"{r.rule_id} [{r.severity}] {r.title}" for r in RULES))
        return 0
    if args.generate_policy:
        print(generate_default_deny(args.generate_policy, args.port))
        return 0
    if not args.target:
        ap.error("Provide target file, --list-rules, or --generate-policy")
    findings = audit_text(Path(args.target).read_text(encoding="utf-8"))
    if args.format == "json":
        print(json.dumps({"findings_count": len(findings), "findings": findings}, indent=2))
    else:
        print(f"K8sEbpfMicroSeg Mini Findings: {len(findings)}")
        for f in findings:
            print(f"  [{f['severity']}] {f['rule_id']} {f['title']}")
    return 2 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
