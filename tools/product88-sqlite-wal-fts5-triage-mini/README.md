# SQLite WAL, PRAGMA, FTS5 & Lock-Timeout Prod Triage Mini (`Product88` MIT Companion)

8-rule (`SQLM001`–`SQLM008`) zero-dependency Python 3.11+ offline validator for SQLite WAL mode, `busy_timeout`, `BEGIN IMMEDIATE`, local storage enforcement, FTS5 sanitization, online backups, and `--triage-incident`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B sqlite_wal_fts5_triage_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B sqlite_wal_fts5_triage_mini.py --triage-incident database-is-locked
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_sqlite_wal_fts5_triage_mini.py
```

Need **100 production recipes (`SQLT001`–`SQLT100`)** in MD/JSON/CSV + **20-Rule CLI** + Dark-Gold Offline HTML Explorer? Upgrade to **`Product88` (`$9`)** at https://whop.com/laabe-studio/ (use **`NEWYEAR2027`** for 20% OFF).
