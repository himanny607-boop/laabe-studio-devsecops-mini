#!/usr/bin/env python3
"""LS-244 MIT Mini — Datadog, Prometheus & OTel Observability Bill Slasher & Cardinality Validator."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

PROFILES: dict[str, tuple[str, int]] = {
    "DATADOG_APM_CUSTOM_METRICS": [
        "Datadog-APM",
        5
    ],
    "DATADOG_LOGS_INDEXED_BURST": [
        "Datadog-Logs",
        3
    ],
    "PROMETHEUS_THANOS_HIGH_CARDINALITY": [
        "Prom/Thanos",
        1
    ],
    "GRAFANA_CLOUD_OTLP_METRICS": [
        "Grafana-Cloud",
        6
    ],
    "OTEL_COLLECTOR_TAIL_SAMPLING": [
        "OTel-Gateway",
        2
    ],
    "K8S_EKS_KUBE_STATE_METRICS": [
        "EKS-KSM",
        2
    ],
    "NEW_RELIC_INGEST_PER_GB": [
        "NewRelic",
        3
    ],
    "VICTORIAMETRICS_CLUSTER_DOWNSAMPLE": [
        "VictoriaMetrics",
        1
    ],
    "AI_LLM_TRACING_SPAN_EXPLOSION": [
        "LLM-Tracing",
        4
    ]
}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    check: Callable[[dict[str, Any]], bool]


RULES: list[Rule] = [
    Rule('OBSVM001', 'CRITICAL', 'Unbounded user_id/request_id labels stripped from metrics', lambda c: bool(c.get('unbounded_id_labels_blocked'))),
    Rule('OBSVM002', 'CRITICAL', 'OTel Collector tail-based sampling active on healthy traces', lambda c: bool(c.get('otel_tail_sampling_enabled'))),
    Rule('OBSVM003', 'CRITICAL', 'Per-team custom metric cardinality quota enforced', lambda c: bool(c.get('custom_metric_quota_enforced'))),
    Rule('OBSVM004', 'CRITICAL', 'DEBUG & TRACE logs dropped at edge collector in prod', lambda c: bool(c.get('prod_debug_logs_dropped'))),
    Rule('OBSVM005', 'HIGH', 'Hot indexed log retention capped <= 14 days', lambda c: float(c.get('hot_log_retention_days_max', 999999)) <= 14),
    Rule('OBSVM006', 'HIGH', 'Max unique series per metric <= 10,000', lambda c: float(c.get('max_series_per_metric', 999999)) <= 10000),
    Rule('OBSVM007', 'HIGH', 'PII & bearer tokens redacted at collector before egress', lambda c: bool(c.get('telemetry_pii_redacted'))),
    Rule('OBSVM008', 'HIGH', 'SHA-256 tamper seal generated on FinOps telemetry baseline', lambda c: bool(c.get('observability_sha256_sealed'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES if not r.check(cfg)]


def analyze_observability(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    stack, f1 = PROFILES.get(profile.upper(), PROFILES["DATADOG_APM_CUSTOM_METRICS"])
    a = max(10.0, float(v1))
    b = max(0.5, float(v2))
    c = max(0.5, float(v3))
    monthly = round((a * 0.008) + (b * 12.0) + (c * 8.0) + (f1 * 100.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{profile.upper()}:{a:.1f}:{annual:.2f}".encode()).hexdigest()
    return {
        "profile": profile.upper(),
        "stack": stack,
        "monthly_protected_usd": monthly,
        "annual_protected_usd": annual,
        "sha256": sha,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="LS-244 MIT Mini — Datadog, Prometheus & OTel Observability Bill Slasher & Cardinality Validator")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument("--analyze-observability", nargs=4, metavar=("PROFILE", "ACTIVE_SERIES_K", "LOG_GB_DAY", "CUSTOM_METRICS"))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r.rule_id, "severity": r.severity, "title": r.title} for r in RULES], indent=2))
        return 0
    if args.audit:
        print(json.dumps(audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8"))), indent=2))
        return 0
    val = getattr(args, "analyze_observability")
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_observability(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
