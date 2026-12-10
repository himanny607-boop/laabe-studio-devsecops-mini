# JWTGuard Mini — Free Zero-Dependency Offline JWT Security Fast Scanner

**Product 28** | **Price:** `$0+` (Free Forever, MIT License) | **Runtime:** Python 3.11+ Standard Library Only (`0` Pip Dependencies)
**Vendor:** QuanTong Master Inc (Brand: Laabe Studio) | **Catalog:** https://laabe-studio.pages.dev/

---

## What It Does

`jwtguard_mini.py` is a drop-in, single-file Python 3.11+ CLI that decodes and audits JWT/JOSE tokens **100% offline** (no PyJWT, no `cryptography`, no online debugger leaking production bearer tokens) and catches 8 critical token security defects immediately:

- `JGM001` — Unsigned `alg: none` or empty/truncated JWS signature
- `JGM002` — Symmetric HMAC signing (`HS256`/`HS384`/`HS512`) warning
- `JGM003` — Unsafe JOSE key headers (`jku`/`x5u` external URLs or embedded inline `jwk`/`x5c` key material)
- `JGM004` — Key identifier (`kid`) path traversal, SQL injection, or command injection sequences
- `JGM005` — Missing `exp` expiration claim or excessive token TTL (`> 3600s`)
- `JGM006` — Missing `iss`/`aud` claims or wildcard `aud: "*"`
- `JGM007` — Plaintext sensitive fields / credential patterns in payload or wildcard privileged scopes (`*`, `admin:all`, `superuser`)
- `JGM008` — Missing `iat`/`jti` anti-replay metadata or oversized token bloat (`> 4096B`)

Outputs **Text**, **JSON**, or **Markdown** reports plus `--strict` CI exit codes.

## Quick Start

```bash
# 1. Scan the bundled sample JWT capture (triggers all 8 checks)
python3 jwtguard_mini.py sample_tokens.json --reference-time 1796785500

# 2. Enforce strict CI gate and export Markdown
python3 jwtguard_mini.py sample_tokens.json --format markdown --strict --out JWT_REPORT.md

# 3. Audit an inline JWT string offline as JSON
python3 jwtguard_mini.py "<compact-jwt-string>" --format json
```

## Run the Automated Tests (28 Unit Tests)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_jwtguard_mini.py -v
```

## Upgrade to Pro & Enterprise (One-Time Perpetual Licenses — Zero Recurring Fees)

When your security, backend, or platform team needs full 24-rule JWT/JWKS auditing, RS/HS algorithm confusion detection, GitHub Actions supply-chain defense, and SARIF 2.1.0 Code Scanning integration:

1. **JWTGuard Pro (`LS-43`, `$89` One-Time)**: Full **24-rule** JWT, JOSE, OAuth & JWKS security CLI (`JG001`–`JG024`), cross-JWKS RS/HS algorithm confusion detection, duplicate JSON key & Base64URL parser-differential checks, JWKS key-rotation & RSA strength auditing, custom JSON policies, **SARIF 2.1.0** for GitHub Code Scanning, and **60 automated unit tests**.
2. **ActionShield Pro (`LS-44`, `$99` One-Time)**: Zero-dependency offline GitHub Actions `.github/workflows/*.yml` supply-chain auditor (**24 rules `AS001`–`AS024`** covering unpinned 40-char SHAs, `write-all` permissions, `pull_request_target` pwn-requests, `${{ github.event.* }}` injection, `persist-credentials`, `curl | sh`, cache poisoning, self-hosted runner exposure, and **SARIF 2.1.0** + **60 automated unit tests**).
3. **Laabe Complete 300-SKU Enterprise Vault (`LS-34`, `$299` One-Time, 25-Seat Corporate License)**: Unlock JWTGuard Pro, ActionShield Pro, and our complete 300-SKU DevSecOps engineering library for up to **25 engineers** under one perpetual corporate license at **https://laabe-studio.pages.dev/**.
