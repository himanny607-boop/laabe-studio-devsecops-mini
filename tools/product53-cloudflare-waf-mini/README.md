# CloudflareWAF Mini (Product 53) — Free Zero-Dependency Cloudflare WAF & Zero Trust Scanner

> **Single-File Pure Python 3.11+ MIT Scanner (`$0+` PWYW) — 8 Core Rules (`CFZM001`–`CFZM008`)**  
> Vendor: **QuanTong Master Inc (Brand: Laabe Studio)** | Website: https://laabe-studio.pages.dev/

## What It Catches Offline (Zero Cloudflare API Keys Needed)

- `CFZM001` (CRITICAL): WAF broad `skip` rules bypassing edge security
- `CFZM002` (HIGH): WAF unconditional `allow` rules
- `CFZM003` (CRITICAL): Zero Trust Access policies allowing `everyone`
- `CFZM004` (CRITICAL): Cloudflared Tunnel `noTLSVerify: true` MITM exposure
- `CFZM005` (CRITICAL): Zone SSL mode set to `off` or `flexible`
- `CFZM006` (HIGH): Weak TLS (`< 1.2`) or `always_use_https = "off"`
- `CFZM007` (HIGH): DNSSEC disabled or sensitive DNS records unproxied (`proxied = false`)
- `CFZM008` (CRITICAL): Plaintext secrets in Worker `plain_text_binding` / `wrangler.toml [vars]`

## Quick Start

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudflare_waf_mini.py sample_vulnerable_cloudflare.tf sample_vulnerable_tunnel.yml
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudflare_waf_mini.py sample_hardened_cloudflare.tf sample_hardened_tunnel.yml
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudflare_waf_mini.py sample_vulnerable_cloudflare.tf --format markdown
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_cloudflare_waf_mini.py -v
```

## Upgrade Paths (Full Enterprise Governance)

| Edition | SKU | Price | Highlights |
| :--- | :---: | :---: | :--- |
| **CloudflareWAF Mini (This Pack)** | `Product53` | `$0+` (MIT) | 8 Core Rules (`CFZM001`–`CFZM008`), Text/JSON/Markdown |
| **CloudflareZeroTrustAndWAFGuard Pro** | **`LS-112`** | **`$99` One-Time** | **All 30 Rules (`CFZ001`–`CFZ030`)**, Managed WAF/Rate Limit/Bot/MFA/HSTS/CAA/Logpush, `--policy`, Executive HTML & **SARIF 2.1.0** |
| **100th Centennial 800-SKU Enterprise 200-Seat Crown Suite** | **`LS-100`** | **`$699` (`$3.50/seat`)** | Full Multi-Domain Enterprise DevSecOps Suite (200 Perpetual Seats) |

Visit https://laabe-studio.pages.dev/ to upgrade.
