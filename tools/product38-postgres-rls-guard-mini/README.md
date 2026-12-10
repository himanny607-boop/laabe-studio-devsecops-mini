# PostgresRLS Mini (`Product38`) — Free Zero-Dependency PostgreSQL / Supabase RLS Scanner

**MIT License | Single-File Pure Python 3 | Zero Dependencies | 8 Core Rules (`RLSM001`–`RLSM008`) | 36 Offline Unit Tests**

Drop `pg_rls_mini.py` into any PostgreSQL or Supabase repository to catch the 8 most dangerous Row-Level Security bugs completely offline before shipping to production.

## Quick Start

```bash
# Scan vulnerable and hardened SQL samples
python3 pg_rls_mini.py sample_vulnerable_schema.sql
python3 pg_rls_mini.py sample_hardened_schema.sql

# Scan a Supabase migrations folder in JSON mode
python3 pg_rls_mini.py ./supabase/migrations --format json --fail-on HIGH

# List all 8 rules
python3 pg_rls_mini.py --list-rules

# Run all 36 unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_pg_rls_mini.py -v
```

## Upgrade to Full Production Coverage

- **PostgresRLSGuard Pro (`LS-68`, `$99` One-Time)**: 28 rules (`RLS001`–`RLS028`), `--emit-rls-patch` auto-hardening SQL generator, `security_invoker` view audit, unindexed RLS predicate & uncached `auth.uid()` performance checks, migration lock gates, `--policy` JSON & **SARIF 2.1.0**.
- **Laabe Complete 500-SKU Enterprise Master Vault (`LS-57`, `$399` / 25 Seats)**: Includes `LS-68` + 500 DevSecOps CLIs & templates.

Visit https://laabe-studio.pages.dev/
