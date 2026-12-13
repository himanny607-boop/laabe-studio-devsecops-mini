# EdgeWAFGuard Mini (`Product63` · Free MIT Lead Magnet)

> **Single-File Pure Python 3.11+ | Zero Third-Party Dependencies | 8 Core Rules (`EDGEM001`–`EDGEM008`) | Text / JSON / Markdown / SARIF 2.1.0 | 68 Automated Unit Tests**

Free, air-gapped, single-file Cloudflare Workers, R2 Storage, Zero-Trust Access & Edge WAF static scanner. Catch hardcoded Wrangler `[vars]` secrets, public `r2.dev` buckets, unparameterized D1 SQL injections, `everyone` Access bypasses, `flexible` SSL downgrades, broad WAF skip rules, wildcard CORS/SSRF, and missing auth rate limits in milliseconds.

## 8 Core Rules (`EDGEM001`–`EDGEM008`)

| Rule | Severity | Description |
| :--- | :---: | :--- |
| `EDGEM001` | CRITICAL | Hardcoded plaintext secret or API token in `wrangler.toml` `[vars]` or Worker source |
| `EDGEM002` | CRITICAL | R2 bucket public access (`r2.dev` / `public_access: true`) exposed without Custom Domain WAF |
| `EDGEM003` | CRITICAL | Unparameterized D1 SQL query string interpolation creating SQL injection risk |
| `EDGEM004` | CRITICAL | Cloudflare Zero-Trust Access policy allows `everyone` without IdP or MFA |
| `EDGEM005` | CRITICAL | Zone SSL/TLS mode set to `off` or `flexible` instead of `strict` |
| `EDGEM006` | CRITICAL | Edge WAF custom rule broadly skips managed rulesets or Managed/OWASP ruleset set to `log`/disabled |
| `EDGEM007` | HIGH | Permissive wildcard CORS with credentials/writes or unvalidated `fetch()` SSRF |
| `EDGEM008` | HIGH | Missing Edge rate limiting on auth/token/GraphQL routes or weakened HTTP DDoS protection |

## Quick Start

```bash
# List all 8 core rules
python3 edge_waf_mini.py --list-rules

# Scan vulnerable vs hardened samples
python3 edge_waf_mini.py sample_vulnerable_wrangler.toml sample_vulnerable_edge.json
python3 edge_waf_mini.py sample_hardened_wrangler.toml sample_hardened_edge.json

# Export SARIF 2.1.0
python3 edge_waf_mini.py sample_vulnerable_edge.json --format sarif -o edge_mini.sarif --fail-on NONE

# Run all 68 unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_edge_waf_mini.py -v
```

## Need Full 28-Rule Coverage + Custom Policy Gate + Executive HTML Reports?

- Upgrade to **Cloudflare Workers, R2 & Edge WAF Security Guard Pro (`LS-142`, `$99` one-time)** for all **28 rules (`CFW001`–`CFW028`)**, `cloudflared` Tunnel & Origin mTLS audits, R2 S3 wildcard token & jurisdiction pinning, Bot Management & request body caps, custom `--policy`, and Dark-Mode Executive HTML reports.
- Explore our **AI/GPU Dark-Gold Flagship — Autonomous Kubernetes GPU Cluster & NVIDIA MIG Security Guard Pro (`LS-143`, `$129`)** with 34 rules & built-in Cross-Surface Attack Chain Engine at https://laabe-studio.pages.dev/

---
*QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/*
