# CSVGuard Mini (Free Single-File CLI)

**Zero-Dependency Python 3.11+ CSV Header Contract, Missing-Value Profiler & Duplicate Primary-Key Detector**

Created by **Laabe Studio (QuanTong Master Inc)** — drop this single file into any repository or CI runner with zero `pip install`.

---

## Features

- **Header Contract Verification**: Enforce required columns (`--require-columns`) and catch UTF-8 BOM or shifted/malformed CSV rows.
- **Missing-Value Profiling**: Per-column empty cell counts and missing percentages across the entire file.
- **Primary & Composite Key Deduplication Check**: Catch single or multi-column duplicate keys (`--primary-key order_id` or `--primary-key tenant,uid`) with exact first-seen row numbers.
- **Multi-Format Reports**: Export clean `text`, `json`, or `markdown` summaries plus `--strict` CI exit code (`2`).

---

## Quick Usage

```bash
python3 csvguard_mini.py data.csv \
  --require-columns id,email,amount \
  --primary-key id \
  --format markdown \
  --strict
```

Run tests:

```bash
python3 -B -m unittest test_csvguard_mini.py -v
```

---

## Need Full Production ETL Validation, Quarantine Splitting & SARIF 2.1.0?

- **Upgrade to CSVGuard Pro (`LS-33`, `$89` one-time)**: Adds streaming **CSV + TSV + JSONL**, full declarative JSON Schema contracts (`int`, `float`, `bool`, `date`, `email`, `url`, `enum`, `regex`, `min`/`max`), automated **`--clean-out`** & **`--quarantine-out`** splitting, schema inference (`infer`), and **SARIF 2.1.0** GitHub Code Scanning output.
- **Equip Your Whole Team (`LS-34`, `$299` one-time — 25 Seats)**: Get **Laabe Complete 300-SKU Enterprise Vault** with 25-seat perpetual commercial licensing (`$11.96/seat`), all 32 zero-dependency developer toolkits indexed, HMAC-SHA256 seat licensing, SQLite WAL seat ledger, and multi-repo compliance auditing.

Explore all tools at **https://laabe-studio.pages.dev/**.
