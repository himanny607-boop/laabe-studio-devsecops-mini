# DuckDBParquetBI Mini (MIT Open-Source Companion for `LS-171` `$24`)

Zero-dependency Python 3.11+ offline validator checking **8 core DuckDB + Parquet partitioning, compression & query cost rules (`DKPM001`–`DKPM008`)** plus a Cloud-Warehouse vs DuckDB+Parquet monthly ROI estimator.

> Need the full **24-Rule Auditor CLI (`DKP001`–`DKP024` with SARIF 2.1.0 & Offline HTML), Partition Sizing Planner, Atomic Staging Partition Publisher, DQ Gate & Hardened BI SQL Templates + QuickStart PDF**?
> Upgrade to **`LS-171` (`$24` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B duckdb_parquet_bi_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
