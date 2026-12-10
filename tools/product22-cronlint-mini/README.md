# CronLint Mini — Free Zero-Dependency Cron Validator & Schedule Forecaster

**Product:** Gumroad Free Starter Tool #22 | **Price:** `$0+` (Pay What You Want)  
**Runtime:** Python 3.11+ (Single File, 100% Standard Library, 0 Third-Party Dependencies)  
**Author:** QuanTong Master Inc (Brand: Laabe Studio) | **Catalog:** https://laabe-studio.pages.dev/

CronLint Mini is a single-file Python 3.11+ CLI that validates 5-field POSIX cron expressions and `@macros`, translates them into plain English, and computes the exact next `N` trigger timestamps — completely offline with zero `pip install`.

---

## Features

- **5-Field Cron + `@macro` Validation**: Ranges, steps, lists, month/weekday aliases (`JAN-DEC`, `SUN-SAT`, `7 -> 0`), `@daily`/`@hourly`/`@weekly`/`@monthly`/`@yearly`, and impossible calendar date detection (e.g., Feb 31).
- **Plain-English Explanation**: Instant human-readable summary of any cron schedule.
- **Next-N Trigger Forecast**: Leap-year aware calendar engine (handles `0 0 29 2 *` cleanly).
- **Three Output Modes**: `text`, `json`, and `markdown` table output, plus CI-friendly exit code `2` on invalid syntax.

---

## Quick Start

```bash
# Validate, explain, and preview the next 5 trigger runs
PYTHONDONTWRITEBYTECODE=1 python3 -B cronlint_mini.py "*/15 9-17 * * 1-5" --count 5

# Export JSON for scripting or CI pipelines
PYTHONDONTWRITEBYTECODE=1 python3 -B cronlint_mini.py "30 2 * * 1-5" --count 6 --format json

# Export a Markdown schedule table for PR reviews or runbooks
PYTHONDONTWRITEBYTECODE=1 python3 -B cronlint_mini.py "@weekly" --count 4 --format markdown

# Run the included 20-test unit suite
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_cronlint_mini.py -v
```

---

## Need Fleet-Wide Crontab & CI Auditing?

Upgrade when your team outgrows single-expression checks:
- **CronLint Pro (`LS-31`, $89):** Full crontab & GitHub Actions workflow auditing, duration-aware Thundering Herd concurrency heatmaps, DST `01:00–03:00` risk detection, SLO max-gap compliance, RFC 5545 `.ics` export, and `--strict` CI gating.
- **MarkdownGate Pro (`LS-32`, $99):** Zero-dependency repository Markdown CI gate for YAML frontmatter contracts, broken relative/`#anchor` links, heading hierarchy, image alt text, reading-time budgets, and SARIF 2.1.0 output.
- **Laabe Studio Complete Agency Vault (`LS-28`, $249, 10 Seats):** Full-catalog 10-seat commercial bundle covering our entire zero-dependency DevOps & engineering CLI suite.

Browse the complete catalog at **https://laabe-studio.pages.dev/**.
