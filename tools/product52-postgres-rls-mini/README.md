# PostgresRLS Mini (Product 52) — Free Zero-Dep PostgreSQL RLS & `pg_hba.conf` Scanner

> **Free (`$0+` PWYW) · MIT Open Source · Pure Python 3.11+ Zero Dependencies**  
> By **Laabe Studio (QuanTong Master Inc)** | https://laabe-studio.pages.dev/

Single-file offline scanner catching the **8 highest-severity PostgreSQL multi-tenant RLS, PII & `pg_hba.conf` mistakes (`PGRM001`–`PGRM008`)** before deployment:

- `PGRM001` (`CRITICAL`): Multi-tenant table missing `ENABLE ROW LEVEL SECURITY`
- `PGRM002` (`HIGH`): RLS table missing `FORCE ROW LEVEL SECURITY`
- `PGRM003` (`CRITICAL`): Overly permissive `USING (true)` / `WITH CHECK (true)` policy
- `PGRM004` (`CRITICAL`): Unencrypted plaintext PII column (`ssn`, `credit_card`, `passport`, `password`, `email`)
- `PGRM005` (`CRITICAL`): Role granted `SUPERUSER` or `BYPASSRLS`
- `PGRM006` (`CRITICAL`): `pg_hba.conf` allows `trust`, `md5`, or plaintext `password`
- `PGRM007` (`CRITICAL`): `pg_hba.conf` exposes non-SSL `host`/`hostnossl` to `0.0.0.0/0` or `::/0`
- `PGRM008` (`HIGH`): `postgresql.conf` disables SSL (`ssl = off`) or leaks PII via `log_statement = 'all'`

## Quick Start

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B postgres_rls_mini.py sample_vulnerable_schema.sql sample_vulnerable_pg_hba.conf
PYTHONDONTWRITEBYTECODE=1 python3 -B postgres_rls_mini.py sample_hardened_schema.sql sample_hardened_pg_hba.conf --format json
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_postgres_rls_mini.py -v
```

## Upgrade Paths
- **Solo Pro (`LS-109`, `$89` one-time)**: **PostgresRLSAndPIIVaultGuard Pro** — Full **30 rules (`PGR001`–`PGR030`)**, `SECURITY DEFINER`, PG15+ `security_invoker`, `pgaudit`, custom `--policy`, Executive HTML & native **SARIF 2.1.0**.
- **Enterprise 200-Seat Crown Suite (`LS-100`, `$699` = `$3.50/seat`)**: 100th Centennial 800-SKU Enterprise 200-Seat DevSecOps Crown Suite at https://laabe-studio.pages.dev/
