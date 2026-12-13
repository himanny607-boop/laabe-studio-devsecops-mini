# CFEdgeSaaS Mini (MIT Open-Source Companion for `LS-155` `$29`)

Zero-dependency Python 3.11+ offline scanner checking **8 core rules (`CFEM001`–`CFEM008`)** for Cloudflare `wrangler.toml` `[vars]` secret leaks, `workers_dev = true`, D1 SQL injection, unbounded `SELECT *` quota killers, wildcard CORS, missing `crypto.subtle.verify`, `eval()`, and secret logging.

> Need the full **TypeScript Cloudflare Workers + D1 SQLite + R2 Zero-Cost SaaS API & Webhook Starter Boilerplate + Hardened `wrangler.toml` + 24-Rule Auditor (`CFE001`–`CFE024`) + Free-Tier Cost Estimator + SARIF/HTML & QuickStart PDF**?
> Upgrade to **`LS-155` (`$29` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B cf_edge_saas_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
