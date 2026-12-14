# PGMultiRegionDR Mini (MIT Open-Source Companion for `LS-201`)

Zero-dependency Python 3.11+ offline validator (8 core rules `PGDM001`–`PGDM008` + `--check-quorum` Patroni DCS checker).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B pg_multiregion_dr_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B pg_multiregion_dr_mini.py --check-quorum 3 5
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full 26-rule Py+TS commercial kit?** Upgrade to **`LS-201` (`$29`)** — Multi-Region PostgreSQL Failover, PITR & RPO=0 Chaos DR Kit at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
