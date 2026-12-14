#!/usr/bin/env python3
"""Enterprise SAML 2.0 SSO IdP Assertion Signature & XSW Audit Mini (MIT · 8 Core Rules · LS-215 Companion)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

RULES = [
    {"rule_id": "SMLM001", "severity": "CRITICAL", "title": "SAML Assertion XML signature verification disabled"},
    {"rule_id": "SMLM002", "severity": "CRITICAL", "title": "XML Signature Wrapping (XSW) strict signed-subtree check disabled"},
    {"rule_id": "SMLM003", "severity": "CRITICAL", "title": "XML parser permits DTD declarations or external entity resolution (XXE)"},
    {"rule_id": "SMLM004", "severity": "CRITICAL", "title": "Weak XML signature algorithm (rsa-sha1 / sha1) accepted"},
    {"rule_id": "SMLM005", "severity": "CRITICAL", "title": "XML comment injection inside NameID not rejected"},
    {"rule_id": "SMLM006", "severity": "HIGH", "title": "Assertion ID replay cache disabled"},
    {"rule_id": "SMLM007", "severity": "HIGH", "title": "Clock skew tolerance exceeds 120 seconds"},
    {"rule_id": "SMLM008", "severity": "HIGH", "title": "IdP NameID email domain not locked to verified tenant domain"},
]

APPROVED_ALGS = {"rsa-sha256", "rsa-sha384", "rsa-sha512", "ecdsa-sha256", "ecdsa-sha384"}


def audit_saml_policy(cfg: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not bool(cfg.get("want_assertions_signed", False)):
        out.append(RULES[0])
    if not bool(cfg.get("xsw_strict_signed_subtree", False)):
        out.append(RULES[1])
    if bool(cfg.get("allow_dtd_or_xxe", True)):
        out.append(RULES[2])
    if str(cfg.get("algorithm", "")).lower() not in APPROVED_ALGS:
        out.append(RULES[3])
    if not bool(cfg.get("reject_nameid_comments", False)):
        out.append(RULES[4])
    if not bool(cfg.get("assertion_replay_cache", False)):
        out.append(RULES[5])
    if int(cfg.get("clock_skew_seconds", 999)) > 120:
        out.append(RULES[6])
    if not bool(cfg.get("verified_domain_lock", False)):
        out.append(RULES[7])
    return out


def is_assertion_valid(algorithm: str, assertion_count: int, raw_nameid: str, domain: str, skew_sec: int = 0) -> bool:
    if algorithm.strip().lower() not in APPROVED_ALGS:
        return False
    if assertion_count != 1:
        return False
    if "<!--" in raw_nameid or "-->" in raw_nameid:
        return False
    if abs(skew_sec) > 120:
        return False
    return raw_nameid.strip().lower().endswith("@" + domain.strip().lower())


def is_relay_state_safe(relay: str) -> bool:
    r = relay.strip()
    return r.startswith("/") and not r.startswith("//")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SAML 2.0 SSO IdP Assertion Signature & XSW Audit Mini (MIT)")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--check-assertion", nargs=4, metavar=("ALG", "COUNT", "NAMEID", "DOMAIN"))
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2) if args.format == "json" else "\n".join(f"{r['rule_id']} [{r['severity']}] {r['title']}" for r in RULES))
        return 0
    if args.check_assertion:
        alg, cnt, nid, dom = args.check_assertion
        ok = is_assertion_valid(alg, int(cnt), nid, dom, 0)
        print(json.dumps({"valid": ok, "algorithm": alg, "assertion_count": int(cnt)}))
        return 0 if ok else 2
    if args.audit:
        findings = audit_saml_policy(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"total_findings": len(findings), "findings": findings}, indent=2))
        return 2 if findings else 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
