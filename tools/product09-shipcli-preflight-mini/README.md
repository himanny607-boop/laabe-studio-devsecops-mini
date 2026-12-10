# ShipCLI Preflight Mini (Free Edition) — 60-Second Quickstart

Pure Python 3.9+ standard library. Zero `pip install`. Zero `.pyc` clutter.

```bash
# 1. Check your local environment & zero-.pyc status
PYTHONDONTWRITEBYTECODE=1 python3 -B shipcli_preflight_mini.py doctor --strict-pyc

# 2. Scan your repo before committing (catches leaked keys, PEMs, local paths & .pyc)
PYTHONDONTWRITEBYTECODE=1 python3 -B shipcli_preflight_mini.py secret-scan .

# 3. Audit a release ZIP (CRC testzip, Zip Slip, .DS_Store, __MACOSX, flat root)
PYTHONDONTWRITEBYTECODE=1 python3 -B shipcli_preflight_mini.py zip-audit your_release.zip --require-flat
```


---

### Want All 13 Production Commands + 24 Unit Tests + Commercial License?
Upgrade to **ShipCLI Pro (`$49` Indie Pro / `$89` Commercial Team)** on our official Stripe storefront (automated company tax invoice included, `txcd_10202003`):
- Official Portal: `https://laabe-studio.pages.dev/`
- Direct Product Page: `https://laabe-studio.pages.dev/products/shipcli-pro?ref=gr-cli`
- Adds 10 Pro commands: `sqlite-backup`, `sqlite-diff`, `csv2json`, `json2csv`, `static-site-audit`, `utm-gen`, `changelog`, `hash-manifest`, `webhook-sim`, and `env-check`.
