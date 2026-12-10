# CertGuard Mini — Free Zero-Dependency Offline X.509 PEM Fast Scanner

**Product 29** | **Price:** `$0+` (Free Forever, MIT License) | **Runtime:** Python 3.11+ Standard Library Only (`0` Pip Dependencies)
**Vendor:** QuanTong Master Inc (Brand: Laabe Studio) | **Catalog:** https://laabe-studio.pages.dev/

---

## What It Does

`certguard_mini.py` is a drop-in, single-file Python 3.11+ CLI with a built-in pure-Python ASN.1 DER decoder that audits X.509 PEM bundles and DER certificates **100% offline** (no `openssl`, no `cryptography`, no pip install) and catches 8 high-impact TLS/PKI defects immediately:

- `CGM001` — Expired certificate (`notAfter <= now`)
- `CGM002` — Certificate expiring within warning window (`<= 30` days / `<= 7` days critical)
- `CGM003` — Leaf validity exceeds CA/B Forum `398`-day public trust ceiling
- `CGM004` — Deprecated signature algorithms (MD2, MD5, SHA-1, DSA-SHA1)
- `CGM005` — Weak public keys (`RSA < 2048` bits, weak EC curves `< 256` bits, or legacy DSA)
- `CGM006` — Missing SubjectAlternativeName (SAN) or malformed/over-exposed wildcard SANs
- `CGM007` — Leaf certificate abusing `BasicConstraints CA:TRUE` or untrusted self-signed leaf
- `CGM008` — Broken certificate chain linkage or accidentally embedded asymmetric key block inside PEM bundle

Outputs **Text**, **JSON**, or **Markdown** reports plus `--strict` CI exit codes.

## Quick Start

```bash
# 1. Scan the bundled sample PEM fixture (triggers all 8 checks immediately)
python3 certguard_mini.py sample_certs.pem --reference-time 2026-12-09T00:00:00Z

# 2. Enforce strict CI gate and export Markdown
python3 certguard_mini.py sample_certs.pem --format markdown --strict --out CERT_REPORT.md --reference-time 2026-12-09T00:00:00Z

# 3. Export structured JSON with SHA-256 fingerprints
python3 certguard_mini.py sample_certs.pem --format json --reference-time 2026-12-09T00:00:00Z
```

## Run the Automated Tests (28 Unit Tests)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_certguard_mini.py -v
```

## Upgrade to Pro & Enterprise (One-Time Perpetual Licenses — Zero Recurring Fees)

When your platform, SRE, or security engineering team needs full 24-rule X.509 governance, SARIF 2.1.0 Code Scanning, and offline SPF/DKIM/DMARC DNS policy auditing:

1. **CertGuard Pro (`LS-45`, `$89` One-Time)**: Full **24-rule** offline X.509 PEM/DER certificate & chain audit CLI (`CG001`–`CG024`) adding outer-vs-TBS signature mismatch, RSA weak exponent checks, CN-not-in-SAN drift, AKI/SKI chain verification, Root-in-bundle detection, intermediate `pathLenConstraint`, `KeyUsage`/`ExtendedKeyUsage`, X.509 v1/v2, low-entropy `< 64`-bit serials, OCSP/CRL revocation checks, custom JSON policies, **SARIF 2.1.0**, and **60 automated unit tests**.
2. **MailAuthGate Pro (`LS-46`, `$99` One-Time)**: Zero-dependency offline SPF/DKIM/DMARC/MTA-STS/TLS-RPT/BIMI DNS policy auditor (**24 rules `MA001`–`MA024`**) with recursive RFC 7208 10-lookup budget calculation, pure-Python DKIM ASN.1 RSA bit-length decoder, hardened BIND/JSON TXT generator, **SARIF 2.1.0**, and **60 automated unit tests**.
3. **Laabe Complete Enterprise Vault (`LS-34`, `$299` One-Time, 25-Seat Corporate License)**: Unlock CertGuard Pro, MailAuthGate Pro, and our complete Laabe Studio DevSecOps toolkit for up to **25 engineers** under one perpetual corporate license at **https://laabe-studio.pages.dev/**.
