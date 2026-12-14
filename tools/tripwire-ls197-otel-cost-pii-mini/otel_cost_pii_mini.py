#!/usr/bin/env python3
"""OTelCostPIIGuard Mini (MIT) — 8-rule OpenTelemetry cost, cardinality & PII validator."""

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
    Rule("OTCM001", "CRITICAL", "Missing memory_limiter processor in collector pipeline"),
    Rule("OTCM002", "HIGH", "Missing batch processor for efficient OTLP export"),
    Rule("OTCM003", "CRITICAL", "Always-on 100% head sampling in production traces"),
    Rule("OTCM004", "HIGH", "Missing tail_sampling processor retaining errors/slow traces"),
    Rule("OTCM005", "CRITICAL", "High-cardinality ID label (user_id/request_id) attached to metrics"),
    Rule("OTCM006", "CRITICAL", "Missing PII redaction processor for email/SSN/card scrubbing"),
    Rule("OTCM007", "HIGH", "OTLP exporter missing gzip/zstd compression"),
    Rule("OTCM008", "HIGH", "OTLP exporter configured with tls.insecure: true"),
)


def audit_text(content: str) -> list[dict]:
    low = content.lower()
    checks = [
        ("OTCM001", "memory_limiter" not in low),
        ("OTCM002", not bool(re.search(r"\bbatch:", low))),
        ("OTCM003", bool(re.search(r"always_on|sampling_percentage:\s*100\b", low))),
        ("OTCM004", "tail_sampling" not in low),
        ("OTCM005", bool(re.search(r"metric_labels:[^\n]*(?:user_id|request_id|session_id)", low))),
        ("OTCM006", not bool(re.search(r"\bredaction:|pii_scrub_enabled:\s*true", low))),
        ("OTCM007", not bool(re.search(r"compression:\s*(?:gzip|zstd)", low))),
        ("OTCM008", bool(re.search(r"insecure:\s*true", low))),
    ]
    rmap = {r.rule_id: r for r in RULES}
    return [{"rule_id": rmap[rid].rule_id, "severity": rmap[rid].severity, "title": rmap[rid].title} for rid, hit in checks if hit]


def estimate_cost(spans_per_sec: float, sample_rate: float = 0.10) -> dict:
    raw_gb = (spans_per_sec * 1200 * 30 * 86400) / (1024 ** 3)
    opt_gb = raw_gb * max(0.01, min(1.0, sample_rate)) * 0.28
    return {
        "raw_monthly_usd": round(raw_gb * 1.70, 2),
        "optimized_monthly_usd": round(opt_gb * 1.70, 2),
        "savings_percent": round((1.0 - (opt_gb / raw_gb)) * 100.0, 2) if raw_gb > 0 else 0.0,
    }


def scrub_text(text: str) -> str:
    out = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[REDACTED_EMAIL]", text)
    out = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]", out)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OTelCostPIIGuard Mini (MIT)")
    ap.add_argument("target", nargs="?")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--estimate-cost", type=float, metavar="SPANS_PER_SEC")
    ap.add_argument("--sample-rate", type=float, default=0.10)
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args(argv)
    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES], indent=2) if args.format == "json" else "\n".join(f"{r.rule_id} [{r.severity}] {r.title}" for r in RULES))
        return 0
    if args.estimate_cost is not None:
        print(json.dumps(estimate_cost(args.estimate_cost, args.sample_rate), indent=2))
        return 0
    if not args.target:
        ap.error("Provide target file, --list-rules, or --estimate-cost")
    findings = audit_text(Path(args.target).read_text(encoding="utf-8"))
    print(json.dumps({"findings_count": len(findings), "findings": findings}, indent=2) if args.format == "json" else f"Findings: {len(findings)}")
    return 2 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
