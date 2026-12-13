#!/usr/bin/env python3
"""S3CloudFrontCostGuard Mini (MIT Open-Source Companion for LS-164 $29).

Zero-dependency Python 3.11+ offline validator:
- 8 core S3 + CloudFront presigned URL & egress rules (S3GM001-S3GM008)
- Presigned URL TTL/HTTPS validator + monthly egress savings estimator
"""

from __future__ import annotations

import argparse
import json
import re
import urllib.parse
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    title: str
    pattern: str
    remediation: str


RULES: tuple[MiniRule, ...] = (
    MiniRule("S3GM001", "CRITICAL", "S3 Public Access Block disabled", r"block_public_acls\s*=\s*false", "Enable all four S3 Public Access Block settings."),
    MiniRule("S3GM002", "CRITICAL", "Public-read S3 ACL configured", r"acl\s*[:=]\s*['\"]public-read(?:-write)?['\"]", "Use private buckets with CloudFront OAC."),
    MiniRule("S3GM003", "HIGH", "Legacy CloudFront OAI used instead of OAC", r"aws_cloudfront_origin_access_identity", "Migrate to aws_cloudfront_origin_access_control (SigV4)."),
    MiniRule("S3GM004", "CRITICAL", "CloudFront allows plaintext HTTP", r"viewer_protocol_policy\s*=\s*['\"]allow-all['\"]", "Set viewer_protocol_policy to redirect-to-https."),
    MiniRule("S3GM005", "CRITICAL", "Excessive presigned URL TTL (> 3600s)", r"(?:ExpiresIn|X-Amz-Expires)\s*[:=]\s*(?:[4-9]\d{3}|\d{5,})", "Cap presigned URL TTL to <= 900s."),
    MiniRule("S3GM006", "CRITICAL", "Wildcard s3:* IAM action", r"['\"]Action['\"]\s*:\s*['\"]s3:\*['\"]", "Grant only s3:GetObject or s3:PutObject on exact prefixes."),
    MiniRule("S3GM007", "HIGH", "CloudFront compression disabled", r"compress\s*=\s*false", "Enable compress = true to cut egress bandwidth."),
    MiniRule("S3GM008", "HIGH", "Direct S3 regional URL exposed", r"https?://[a-z0-9.-]+\.s3(?:\.[a-z0-9-]+)?\.amazonaws\.com/", "Serve objects via CloudFront domain with OAC."),
)


def validate_url(url: str, max_ttl: int = 900) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query)
    issues = []
    if parsed.scheme.lower() != "https":
        issues.append("Non-HTTPS scheme")
    host = (parsed.hostname or "").lower()
    if ".s3." in host or host.endswith(".amazonaws.com"):
        issues.append("Direct S3 host bypasses CloudFront")
    if "X-Amz-Expires" in qs:
        ttl = int(qs["X-Amz-Expires"][0])
        if ttl <= 0 or ttl > max_ttl:
            issues.append(f"TTL {ttl}s outside (0, {max_ttl}]")
    elif "Expires" not in qs:
        issues.append("Missing expiration parameter")
    return {"url": url, "passed": len(issues) == 0, "issues": issues}


def estimate_egress_savings(gb: float) -> dict[str, float]:
    if gb < 0:
        raise ValueError("gb must be >= 0")
    s3_usd = round(max(0.0, gb - 100.0) * 0.09, 2)
    cf_usd = round(max(0.0, gb - 1000.0) * 0.085, 2)
    return {"monthly_gb": gb, "s3_direct_usd": s3_usd, "cloudfront_usd": cf_usd, "monthly_savings_usd": round(max(0.0, s3_usd - cf_usd), 2)}


def scan_text(text: str, filename: str = "<input>") -> dict[str, Any]:
    findings = []
    for r in RULES:
        for m in re.finditer(r.pattern, text, flags=re.IGNORECASE | re.MULTILINE):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({"rule_id": r.rule_id, "severity": r.severity, "title": r.title, "file": filename, "line": line_no, "remediation": r.remediation})
    score = max(0, 100 - sum(15 if f["severity"] == "CRITICAL" else 10 for f in findings))
    return {"tool": "S3CloudFrontCostGuard Mini", "rules_total": len(RULES), "findings_count": len(findings), "score": score, "findings": findings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="s3-cf-egress-mini", description="S3CloudFrontCostGuard Mini (MIT)")
    p.add_argument("target", nargs="?", help="File to scan")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--egress-gb", type=float)
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2))
        return 0
    if args.egress_gb is not None:
        print(json.dumps(estimate_egress_savings(args.egress_gb), indent=2))
        return 0
    if not args.target:
        p.print_help()
        return 0
    path = Path(args.target)
    rep = scan_text(path.read_text(encoding="utf-8", errors="ignore"), path.name)
    print(json.dumps(rep, indent=2))
    return 1 if rep["findings_count"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
