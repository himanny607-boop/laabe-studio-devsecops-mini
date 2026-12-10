# OAuthGate Mini — Free Zero-Dependency Offline OAuth 2.1, PKCE & OIDC Fast Scanner

**Gumroad Product #31** | **Price:** `$0+` (Free Forever, MIT License) | **Runtime:** Python 3.11+ Standard Library Only (`0` Pip Dependencies)
**Vendor:** QuanTong Master Inc (Brand: Laabe Studio) | **Catalog:** https://laabe-studio.pages.dev/

---

## What It Does

`oauthgate_mini.py` is a drop-in, single-file Python 3.11+ CLI that audits OAuth 2.1, PKCE, OpenID Connect Discovery (`/.well-known/openid-configuration`), Redirect URIs, and JWKS/JWT configs **100% offline** (zero pip dependencies, air-gapped CI ready) and catches **8 critical identity & auth defects (`OGM001`–`OGM008`)** immediately:

- `OGM001` — PKCE `S256` missing or insecure `plain` downgrade allowed
- `OGM002` — Deprecated Implicit (`implicit`/`token`) or ROPC (`password`) grant enabled
- `OGM003` — Non-HTTPS `issuer`, issuer mismatch, or plaintext/SSRF internal OIDC endpoints (`169.254.169.254`, loopback, private IPs)
- `OGM004` — Wildcard (`*`), plaintext HTTP web redirect URI, fragment (`#`), path traversal (`..`), open-redirect query params (`?next=`), or `javascript:` scheme
- `OGM005` — Public (SPA/native) client embedding a static `client_secret`
- `OGM006` — Access Token TTL > 3600s or Refresh Token missing rotation / reuse detection
- `OGM007` — Wildcard scopes (`*`, `admin:*`) or missing/wildcard token `audience` binding
- `OGM008` — Private JWK material (`d`/`p`/`q`/`k`) leaked into public JWKS, or unsafe `alg=none` / `HS256`

Outputs **Text**, **JSON**, or **Markdown** reports plus `--strict` CI exit codes.

## Quick Start

```bash
# 1. Scan the bundled sample OAuth/OIDC fixture (triggers all 8 checks immediately)
python3 oauthgate_mini.py sample_oauth.json

# 2. Export Markdown report and enforce --strict CI exit code
python3 oauthgate_mini.py sample_oauth.json --format markdown --strict --out OAUTH_REPORT.md

# 3. Export JSON report with expected issuer check
python3 oauthgate_mini.py sample_oauth.json --expected-issuer https://auth.laabe.example --format json

# 4. List all 8 built-in rules
python3 oauthgate_mini.py --rules
```

## Run the Automated Tests (30 Unit Tests)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_oauthgate_mini.py -v
```

## Upgrade to Pro & Enterprise (One-Time Perpetual Licenses — Zero Recurring Fees)

When your IAM, AppSec, or platform engineering team needs full 26-rule OAuth 2.1 / FAPI governance, SARIF 2.1.0 Code Scanning, and polyglot AST ReDoS defense:

1. **OAuthGate Pro (`LS-49`, `$89` One-Time)**: Expands to **26 production OAuth 2.1 / RFC 9700 / OIDC rules (`OG001`–`OG026`)**, RSA `< 2048`-bit modulus & weak exponent (`e < 65537`) math checks, EC curve allowlists, duplicate/missing `kid` checks, `jku`/`x5u`/inline `jwk` header injection blocking, RFC 9207 `iss` mix-up & PAR (RFC 9126) / DPoP / mTLS / JAR verification, custom JSON policy templates, **SARIF 2.1.0** for GitHub Code Scanning, and **57 automated unit tests**.
2. **ReDoSGuard Pro (`LS-50`, `$99` One-Time — 50th Milestone Edition!)**: Zero-dependency **pure-Python regex lexer & recursive-descent AST engine** (`16 rules RG001–RG016`) that statically catches `O(2^n)` nested quantifiers, overlapping alternations, and `O(n^2)` backtracking across **Python, JS/TS, Go, and Java** source files with automatic safe-rewrite advice, non-degenerate test probes, **SARIF 2.1.0**, and **66 automated unit tests**.
3. **Laabe Complete Enterprise Vault (`LS-34`, `$299` One-Time, 25-Seat Corporate License)**: Unlock OAuthGate Pro (`LS-49`), ReDoSGuard Pro (`LS-50`), and our entire 50-tool Laabe Studio DevSecOps CLI portfolio for up to **25 engineers** under one perpetual corporate license at **https://laabe-studio.pages.dev/**.
