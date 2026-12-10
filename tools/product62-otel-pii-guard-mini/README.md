# OtelPIIGuard Mini (`Product62` · Free MIT Lead Magnet)

> **Single-File Pure Python 3.11+ | Zero Third-Party Dependencies | 8 Core Rules (`OTELM001`–`OTELM008`) | Text / JSON / Markdown / SARIF 2.1.0 | 66 Automated Unit Tests**

Free, air-gapped, single-file OpenTelemetry Collector & Span PII/Secret scanner. Catch unencrypted `0.0.0.0` OTLP receivers, `insecure: true` exporters, hardcoded tokens, missing PII redaction processors, plaintext emails/SSNs/cards/JWTs inside spans, verbose production `debug` exporters, high-cardinality metric labels (`user_id`/`session_id`), and missing `memory_limiter` processors in milliseconds.

## 8 Core Rules (`OTELM001`–`OTELM008`)

| Rule | Severity | Description |
| :--- | :---: | :--- |
| `OTELM001` | CRITICAL | OTLP receiver bound to `0.0.0.0` without TLS |
| `OTELM002` | CRITICAL | OTLP exporter disables TLS or certificate verification |
| `OTELM003` | CRITICAL | Hardcoded plaintext secret or authorization token in OTel config |
| `OTELM004` | CRITICAL | Collector pipeline missing PII redaction/scrubbing processor |
| `OTELM005` | CRITICAL | Plaintext PII or credential leaked in telemetry Span/Log sample |
| `OTELM006` | HIGH | `debug`/`logging` exporter configured with `verbosity: detailed` |
| `OTELM007` | HIGH | Unbounded high-cardinality attribute (`user_id`, `session_id`, etc.) in metric dimensions |
| `OTELM008` | HIGH | Collector pipeline missing `memory_limiter` as first processor |

## Quick Start

```bash
# List all 8 core rules
python3 otel_pii_mini.py --list-rules

# Scan vulnerable vs hardened samples
python3 otel_pii_mini.py sample_vulnerable_otel.yaml sample_vulnerable_spans.json
python3 otel_pii_mini.py sample_hardened_otel.yaml sample_hardened_spans.json

# Export SARIF 2.1.0
python3 otel_pii_mini.py sample_vulnerable_otel.yaml --format sarif -o otel_mini.sarif --fail-on NONE

# Run all 66 unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_otel_pii_mini.py -v
```

## Need Full 28-Rule Coverage + K8s CRDs + HTML Reports + Custom Policy Gate?

- Upgrade to **OpenTelemetry & Observability PII Vault Guard Pro (`LS-139`, `$99` one-time)** for all **28 rules (`OTEL001`–`OTEL028`)**, Kubernetes `OpenTelemetryCollector`/`Instrumentation` CRD auditing, SQL/HTTP instrumentation PII rules, `tail_sampling` & histogram FinOps controls, custom `--policy`, and Executive HTML reports.
- Explore the **140th Edition AI Agent Sandbox & MCP Gateway Enterprise Guard Pro (`LS-140`, `$129` Dark-Gold Flagship)** at https://laabe-studio.pages.dev/

---
*QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/*
