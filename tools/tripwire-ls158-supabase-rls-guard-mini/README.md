# SupabaseRLSGuard Mini (MIT Open-Source Companion for `LS-158` `$29`)

Zero-dependency Python 3.11+ offline validator checking **8 core rules (`RLSM001`–`RLSM008`)** for Next.js + Supabase PostgreSQL multi-tenant RLS: missing `ENABLE/FORCE ROW LEVEL SECURITY`, permissive `USING (true)` / `WITH CHECK (true)`, mutable `user_metadata` JWT claims, `SECURITY DEFINER` missing `SET search_path = ''`, client-exposed `NEXT_PUBLIC_*SERVICE_ROLE*`, and insecure server `auth.getSession()`.

> Need the full **4 Production FORCE-RLS SQL Blueprints + Hardened Next.js 15 SSR/API Starter + 24-Rule `supabase_rls_guard_cli.py` (`RLS001`–`RLS024`) + RLS Table Coverage Matrix + SARIF/HTML & QuickStart PDF**?
> Upgrade to **`LS-158` (`$29` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B supabase_rls_guard_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
