# Cloud DB (PostgreSQL, AWS RDS & Snowflake) Cost Mini (`LS-227` MIT Companion)

8-rule (`DBOPM001`–`DBOPM008`) zero-dependency Python 3.11+ offline validator for PostgreSQL slow queries, AWS RDS index/Graviton waste, and Snowflake Warehouse `AUTO_SUSPEND` credit burn.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B cloud_db_cost_optimizer_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B cloud_db_cost_optimizer_mini.py --snowflake-waste X-LARGE 600 20
PYTHONDONTWRITEBYTECODE=1 python3 -B cloud_db_cost_optimizer_mini.py --rds-index-waste 200 gp3
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_cloud_db_cost_optimizer_mini.py
```

Need **28 rules (`DBOP001`–`DBOP028`)**, EXPLAIN query-plan analyzer with `CREATE INDEX CONCURRENTLY` DDL, redundant/bloated index hunter, SARIF/HTML/CSV reports & Py/TS Starters? Upgrade to **`LS-227` (`$29`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
