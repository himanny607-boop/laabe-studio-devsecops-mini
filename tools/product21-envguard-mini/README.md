# EnvGuard Mini (`$0+` Free Edition)

**Single-File Zero-Dependency Dotenv Diff & Required-Key Checker for Python 3.11+**

By **Laabe Studio** (QuanTong Master Inc) | https://laabe-studio.pages.dev/

---

## What It Does

Drop `envguard_mini.py` into any repository to catch missing `.env` variables before deployment—100% offline, zero `pip install`, pure Python 3.11+ standard library.

- **Two-File Diff (`diff`)**: Compare `.env.example` vs `.env` (or `dev.env` vs `prod.env`) with parity percentage, missing/extra/changed classification, automatic sensitive-value masking, and Text / JSON / Markdown output.
- **Required-Key Check (`check`)**: Verify required variables via `--required KEY1,KEY2` or an `--example .env.example` template with non-zero CI exit codes on missing or empty keys.

---

## Quick Start

```bash
# 1. Verify the bundled 20-test suite
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_envguard_mini.py -v

# 2. Diff two dotenv files (fail CI if target is missing any baseline key)
PYTHONDONTWRITEBYTECODE=1 python3 -B envguard_mini.py diff .env.example .env --fail-on-missing

# 3. Export a Markdown diff table
PYTHONDONTWRITEBYTECODE=1 python3 -B envguard_mini.py diff dev.env prod.env --format md

# 4. Validate required keys from a template or explicit list
PYTHONDONTWRITEBYTECODE=1 python3 -B envguard_mini.py check .env --example .env.example
PYTHONDONTWRITEBYTECODE=1 python3 -B envguard_mini.py check .env --required APP_ENV,SERVICE_PORT
```

---

## Ready for Production CI/CD & Observability? Upgrade Path

| Toolkit | Best For | Pricing |
|---|---|---|
| **EnvGuard Mini (This Free CLI)** | Quick two-file diff + required-key checks | `$0+` Free |
| **LS-29 EnvGuard Pro** | 10-type JSON Schema contracts (`int`/`float`/`bool`/`url`/`enum`/`port`/`regex`/`json`/`csv`), `dev`/`staging`/`prod` drift matrix, `env_overrides`, placeholder blocking, SARIF 2.1.0 GitHub Code Scanning | `$89` One-Time |
| **LS-30 LogLens Pro** | Zero-dependency JSONL/NDJSON structured log anomaly profiler: P50/P95/P99 latency percentiles, time-window z-score spike detection, distributed `traceId` bottleneck slicing, Markdown/CSV/JSON postmortems | `$99` One-Time |
| **LS-28 Complete Agency Vault** | Our complete engineering toolkit vault with a **10-Seat Commercial License** | `$249` One-Time |

Explore the full catalog at **https://laabe-studio.pages.dev/**.
