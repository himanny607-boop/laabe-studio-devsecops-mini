# SQLBench Mini — Free Zero-Dependency SQLite Query Plan & PRAGMA Auditor

**Price:** `$0+` (MIT License) | **Author:** Laabe Studio (QuanTong Master Inc)
**Python:** `3.11+` | **Dependencies:** `0` (Single File, 100% Python Standard Library)

SQLBench Mini inspects any SQLite `.db` file offline using `EXPLAIN QUERY PLAN` and core PRAGMA checks (`journal_mode`, `synchronous`, `foreign_keys`, `cache_size`). It flags full table scans (`SCAN`) and temporary B-tree sorts (`USE TEMP B-TREE`) and outputs **Text, JSON, or Markdown** reports with `--strict` CI exit codes.

---

## Quick Start

```bash
# Audit inline queries + PRAGMA settings
python3 sqlbench_mini.py app.db \
  --query "SELECT id FROM orders WHERE status = 'paid' ORDER BY created_at DESC" \
  --strict

# Audit a .sql file and export Markdown
python3 sqlbench_mini.py app.db \
  --sql-file queries.sql \
  --format markdown --out audit.md

# JSON output for CI pipelines
python3 sqlbench_mini.py app.db --query "SELECT * FROM users WHERE email = 'a@example.org'" --format json
```

---

## Run Automated Tests (24 Unit Tests)

```bash
python3 -B -m unittest test_sqlbench_mini.py -v
```

---

## Need Automatic `CREATE INDEX` DDL, P50/P95/P99 Latency Benchmarks & Dark HTML Reports?

Upgrade anytime with one-time perpetual commercial licenses (zero subscriptions):

- **SQLBench Pro (`LS-35`, `$89`)**: Adds automatic **`CREATE INDEX` DDL generation** with SQL alias resolution, multi-iteration **P50/P95/P99/Mean/Max latency benchmarking**, `--max-p95-ms` SLA gates, and **self-contained dark-mode HTML reports**.
- **ChangelogBot Pro (`LS-36`, `$99`)**: Zero-dependency **Conventional Commits 1.0.0**, strict **SemVer 2.0.0**, **Keep a Changelog 1.1.0**, and CI `tag-gate` CLI.
- **Laabe Complete 300-SKU Enterprise Vault (`LS-34`, `$299`, 25 Seats)**: Full 25-seat enterprise license for our entire zero-dependency developer suite.

Explore the catalog: https://laabe-studio.pages.dev/
