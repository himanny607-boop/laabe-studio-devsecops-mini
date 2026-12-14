#!/usr/bin/env python3
"""SBOM, VEX, CycloneDX & Dependency Pinning Mini (MIT · 8 Core Rules · LS-213 Companion)."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "SBM001", "severity": "CRITICAL", "title": "SBOM missing valid CycloneDX >=1.5 or SPDX >=2.3 header"},
    {"rule_id": "SBM002", "severity": "CRITICAL", "title": "Components missing PURL or SHA-256 cryptographic digest"},
    {"rule_id": "SBM003", "severity": "CRITICAL", "title": "Floating or wildcard dependency versions (^, ~, *, latest) detected"},
    {"rule_id": "SBM004", "severity": "CRITICAL", "title": "Unscoped internal package names exposed to dependency confusion"},
    {"rule_id": "SBM005", "severity": "CRITICAL", "title": "Exploitable CRITICAL/HIGH CVE or active CISA KEV unmitigated in VEX"},
    {"rule_id": "SBM006", "severity": "HIGH", "title": "Package install lifecycle scripts (postinstall) enabled during CI build"},
    {"rule_id": "SBM007", "severity": "HIGH", "title": "VEX not_affected claim missing approved OpenVEX/CycloneDX justification"},
    {"rule_id": "SBM008", "severity": "HIGH", "title": "Restricted strong-copyleft license (AGPL/GPL) detected without waiver"},
]

EXACT_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
SHA256_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{64}$", re.IGNORECASE)


def audit_sbom_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if str(cfg.get("sbom_format", "")).lower() not in {"cyclonedx-1.5", "cyclonedx-1.6", "spdx-2.3", "spdx-3.0"}:
        out.append(RULES[0])
    if not bool(cfg.get("purl_and_sha256_complete", False)):
        out.append(RULES[1])
    if bool(cfg.get("floating_versions_found", False)):
        out.append(RULES[2])
    if bool(cfg.get("unscoped_internal_pkgs", False)):
        out.append(RULES[3])
    if int(cfg.get("exploitable_cve_count", 0)) > 0 or int(cfg.get("cisa_kev_count", 0)) > 0:
        out.append(RULES[4])
    if bool(cfg.get("install_scripts_enabled", False)):
        out.append(RULES[5])
    if bool(cfg.get("vex_missing_justification", False)):
        out.append(RULES[6])
    if bool(cfg.get("restricted_copyleft_found", False)):
        out.append(RULES[7])
    return out


def is_pin_valid(version: str, sha256_digest: str) -> bool:
    return bool(EXACT_SEMVER_RE.match(version.strip()) and SHA256_RE.match(sha256_digest.strip()))


def is_vex_suppressed(status: str, justification: str) -> bool:
    s = status.strip().lower()
    if s == "fixed":
        return True
    return s == "not_affected" and justification.strip().lower() in {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "inline_mitigations_already_exist",
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SBOM, VEX & Dependency Pinning Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-pin", nargs=2, metavar=("VERSION", "SHA256"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_pin:
        ver, digest = args.check_pin
        ok = is_pin_valid(ver, digest)
        print(json.dumps({"version": ver, "valid": ok}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_sbom_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
