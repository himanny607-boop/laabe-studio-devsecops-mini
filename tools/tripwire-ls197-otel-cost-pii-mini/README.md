# OTelCostPIIGuard Mini (MIT Open-Source Companion for `LS-197`)

Zero-dependency Python 3.11+ offline validator (8 core rules `OTCM001`–`OTCM008` + `--estimate-cost`).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B otel_cost_pii_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full commercial pack?** Upgrade to **`LS-197` (`$19`)** — 22-Rule Py+TS OpenTelemetry Cost Control, Sampling, Cardinality & Log PII Scrub Kit at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
