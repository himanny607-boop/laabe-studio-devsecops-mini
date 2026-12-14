# PGExplainVacuumLockTriage Mini (MIT Open-Source Companion for `Product82`)

Zero-dependency Python 3.11+ offline validator (8 core rules `PGTM001`–`PGTM008` + `--triage-xid`).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B pg_explain_vacuum_lock_triage_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full 100-Ref SQL Playbook?** Upgrade to **`Product82` (`$9`)** — PostgreSQL `EXPLAIN ANALYZE`, Vacuum, Lock & Connection Storm Prod Triage 100-Ref (MD/JSON/CSV + 20-Rule CLI + Dark-Gold Offline HTML) at https://whop.com/laabe-studio/ (use **`NEWYEAR2027`** for **20% OFF**).
