#!/usr/bin/env python3
"""ObsCardinalityCost Mini (LS-294 Companion) — Open-Source MIT Companion to LS-294 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "DD_CUSTOM_METRIC_CARDINALITY_CAP": [
        "Datadog-MetricsWithoutLimits-Cap",
        0.64,
        268000,
        64.0
    ],
    "NEW_RELIC_NERDGRAPH_DROP_RULE": [
        "NRQL-Drop-Healthz-Debug-Rule",
        0.63,
        254000,
        63.0
    ],
    "CLOUDWATCH_INFREQUENT_ACCESS_TIER": [
        "CW-IA-Plus-S3-Parquet-Archive",
        0.62,
        246000,
        62.0
    ],
    "OTEL_TAIL_ERROR_SAMPLING_10PCT": [
        "OTel-100PctErr-10PctBaseline",
        0.65,
        282000,
        65.0
    ],
    "K8S_VECTOR_LOG_EDGE_FILTER": [
        "Vector-DaemonSet-PreIngest-Trim",
        0.63,
        252000,
        63.0
    ],
    "USER_REQUEST_ID_TAG_BLOCKLIST": [
        "Strip-UUID-Email-IP-MetricTags",
        0.64,
        264000,
        64.0
    ]
}
RULES = [
    ('OBSKM001', 'CRITICAL', 'Block High-Cardinality Metric Tags', 'Forbid unbounded labels (`user_id`, `request_id`, `trace_id`, `email`, `ip`) on custom metrics', lambda c: bool(c.get('high_cardinality_tag_blocked'))),
    ('OBSKM002', 'CRITICAL', 'Custom Series <= 500 Per Service', 'Cap custom metric active time-series per microservice at <= 500 via Metrics-without-Limits/relabel', lambda c: 0 < float(c.get('max_series_per_service', 999999)) <= 500.0),
    ('OBSKM003', 'CRITICAL', 'OTel Tail Error & Latency Sampling', 'Enable OTel Collector tail-sampling: retain 100% errors & slow traces (>1s) and <= 10% healthy 200s', lambda c: bool(c.get('otel_tail_sampling_enabled'))),
    ('OBSKM004', 'CRITICAL', 'Drop Healthcheck & Static Noise', 'Filter `/healthz`, `/ready`, `/metrics`, and ALB 200 static-asset logs before vendor ingest', lambda c: bool(c.get('noise_log_drop_filter_on'))),
    ('OBSKM005', 'CRITICAL', 'Hot Log Retention <= 14 Days', 'Cap expensive vendor hot-index log retention to <= 14 days and stream cold archive to S3/GCS Parquet', lambda c: 0 < float(c.get('max_hot_log_retention_days', 999999)) <= 14.0),
    ('OBSKM006', 'CRITICAL', 'Block Production DEBUG/TRACE Logs', 'Enforce `INFO`/`WARN` minimum log level in production and reject verbose `DEBUG`/`TRACE` payloads', lambda c: bool(c.get('prod_debug_logs_blocked'))),
    ('OBSKM007', 'CRITICAL', 'Ingest Surge Billing Breaker', 'Auto-throttle non-critical info logs and page SRE when hourly ingest exceeds 2.5x 7-day rolling baseline', lambda c: bool(c.get('ingest_spike_breaker_on'))),
    ('OBSKM008', 'CRITICAL', 'Pre-Ingest PII & Token Redaction', 'Scrub JWTs, Bearer tokens, SSNs, and credit cards inside Vector/OTel before external vendor egress', lambda c: bool(c.get('pre_ingest_pii_redacted'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(0.01, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='ObsCardinalityCost Mini (LS-294 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-obs-cost', nargs=4, metavar=('PROFILE', 'DAILY_LOG_GB', 'CUSTOM_SERIES_K', 'INGEST_COST_PER_GB_USD'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_obs_cost')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
