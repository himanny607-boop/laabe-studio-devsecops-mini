# Zero-Downtime DB Schema Migration & Dual-Write Mini (MIT · `LS-211` Companion)

Zero-dependency 8-rule Expand-Contract DDL lock-timeout, concurrent index, chunked backfill & dual-write parity audit CLI.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B zerodowntime_schema_dualwrite_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B zerodowntime_schema_dualwrite_mini.py --check-ddl ADD_COLUMN_NULLABLE 2000
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_zerodowntime_schema_dualwrite_mini.py
```

Need all **24 rules (`ZDMG001`–`ZDMG024`)**, `--simulate-migration`, `--verify-dualwrite`, SARIF 2.1.0, Py+TS Starters & Offline Workbench HTML? Upgrade to **`LS-211` (`$24`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
