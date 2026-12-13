# SQLiteWALLitestream Mini (MIT Open-Source Companion for `LS-162` `$24`)

Zero-dependency Python 3.11+ offline validator checking **8 core rules (`SWLM001`–`SWLM008`)** for single-node SQLite WAL concurrency and Litestream continuous backup configs — plus an R2/S3 replica storage & RTO estimator.

> Need the full **Zero-Dep `ProductionSQLiteWAL` Runtime (`BEGIN IMMEDIATE` + online `.backup()` + SHA-256), Hardened R2/S3 `litestream_production.yml`, `docker_compose_zeroops.yml`, `restore_and_verify.sh`, 24-Rule CLI (`SWL001`–`SWL024`) + Live `verify-db` & QuickStart PDF**?
> Upgrade to **`LS-162` (`$24` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B sqlite_wal_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
