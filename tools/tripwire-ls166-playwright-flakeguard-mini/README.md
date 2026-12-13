# PlaywrightFlakeGuard Mini (MIT Open-Source Companion for `LS-166` `$19`)

Zero-dependency Python 3.11+ offline validator checking **8 core Playwright E2E flake & CI cost rules (`PWFM001`–`PWFM008`)** plus a CI shard speedup estimator.

> Need the full **22-Rule Static Auditor CLI (`PWF001`–`PWF022` with SARIF 2.1.0 / Markdown / Offline HTML), Full CI Monthly Runner Cost Calculator, Flake Quarantine Ledger, Hardened `playwright.config.ts`, 4-Shard Cached GitHub Actions YAML, Visual Diff Stabilizer & QuickStart PDF**?
> Upgrade to **`LS-166` (`$19` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B playwright_flakeguard_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
