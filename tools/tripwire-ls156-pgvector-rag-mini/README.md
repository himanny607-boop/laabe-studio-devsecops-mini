# PgvectorRAG Mini (MIT Open-Source Companion for `LS-156` `$24`)

Zero-dependency Python 3.11+ offline validator checking **8 core rules (`PGVM001`–`PGVM008`)** for PostgreSQL + `pgvector` HNSW/IVFFlat indexes, >2000-dim float32 traps, HNSW `m`/`ef_construction` bounds, ANN `LIMIT` safety, `ENABLE ROW LEVEL SECURITY`, permissive `USING (true)` leaks, SQL injection, and hardcoded DSN passwords — plus HNSW RAM estimator.

> Need the full **4 Multi-Tenant RLS + `halfvec` HNSW + Hybrid BM25 RRF SQL Blueprints + 22-Rule `pgvector_rag_guard_cli.py` (`PGV001`–`PGV022`) + Hybrid Latency Budget Calculator + SARIF/HTML & QuickStart PDF**?
> Upgrade to **`LS-156` (`$24` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B pgvector_rag_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
