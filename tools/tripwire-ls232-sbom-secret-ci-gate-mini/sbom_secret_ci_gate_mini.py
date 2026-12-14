#!/usr/bin/env python3
"""LS-232 MIT Mini — GitHub Actions, Docker & SBOM Secret-Leak CI Gatekeeper."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "AWS_KEY": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "STRIPE_KEY": re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b"),
    "GITHUB_PAT": re.compile(r"\bghp_[0-9A-Za-z]{20,}\b"),
    "OPENAI_KEY": re.compile(r"\bsk-proj-[0-9A-Za-z_-]{16,}\b"),
    "ANTHROPIC_KEY": re.compile(r"\bsk-ant-[0-9A-Za-z_-]{16,}\b"),
    "PEM_KEY": re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule("SBCIM001", "CRITICAL", "GitHub Actions pinned to full 40-char commit SHA", lambda c: bool(c.get("actions_pinned_to_full_sha"))),
    Rule("SBCIM002", "CRITICAL", "Least-privilege GITHUB_TOKEN permissions enforced", lambda c: bool(c.get("least_privilege_permissions_set"))),
    Rule("SBCIM003", "CRITICAL", "OIDC short-lived cloud auth used without static keys", lambda c: bool(c.get("oidc_federation_enabled")) and not bool(c.get("static_cloud_keys_in_ci"))),
    Rule("SBCIM004", "CRITICAL", "CI secret-leak gate active with 0 detected leaks", lambda c: bool(c.get("secret_scan_gate_enabled")) and int(c.get("leaked_secrets_detected", 1)) == 0),
    Rule("SBCIM005", "CRITICAL", "Docker base images pinned to @sha256 digest & non-root USER", lambda c: bool(c.get("docker_base_images_digest_pinned")) and bool(c.get("docker_non_root_user_enforced"))),
    Rule("SBCIM006", "CRITICAL", "CycloneDX/SPDX SBOM + SLSA v1.0 provenance generated", lambda c: bool(c.get("sbom_generated_on_build")) and bool(c.get("slsa_provenance_attested"))),
    Rule("SBCIM007", "CRITICAL", "Zero unmitigated Critical/High KEV CVEs in SBOM", lambda c: int(c.get("critical_kev_cves_count", 99)) == 0),
    Rule("SBCIM008", "HIGH", "Lockfiles hash-pinned with install scripts disabled", lambda c: bool(c.get("lockfile_hash_and_noscripts_enforced"))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def scan_ci_gate(blob: str, max_cvss: float = 0.0, sha_pinned: bool = True) -> dict[str, Any]:
    hits = sorted(k for k, p in SECRET_PATTERNS.items() if p.search(blob))
    gate = "BLOCK" if (hits or float(max_cvss) >= 7.0 or not sha_pinned) else "ALLOW"
    sha = hashlib.sha256(f"{hits}:{max_cvss:.1f}:{sha_pinned}:{gate}".encode()).hexdigest()
    return {"gate": gate, "secrets": hits, "max_cvss": round(float(max_cvss), 1), "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-232 MIT Mini — SBOM & Secret-Leak CI Gatekeeper")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--gate-check", nargs=3, metavar=("BLOB", "MAX_CVSS", "SHA_PINNED"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    if args.gate_check:
        b, cv, sp = args.gate_check
        print(json.dumps(scan_ci_gate(b, float(cv), sp.lower() == "true"), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
