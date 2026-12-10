# PostQuantumPQC Mini (`Product50` — 50th Milestone Edition, Free MIT)

**Single-File, Zero-Dependency Python 3.11+ Post-Quantum Cryptography (NIST FIPS 203/204/205) & CBOM Readiness Scanner**

Celebrating **Laabe Studio's 50th Gumroad Release**, **PostQuantumPQC Mini** lets any developer, security architect, or DevSecOps team audit X.509 PEM certificates, Nginx/Envoy TLS, and OpenSSH configs offline in milliseconds — with **8 core rules (`PQCM001`–`PQCM008`)** and built-in CBOM asset preview.

## Quick Start

```bash
# List all 8 core PQC rules
python3 pqc_readiness_mini.py --list-rules

# Audit vulnerable samples with CBOM preview
python3 pqc_readiness_mini.py sample_vulnerable_tls.conf sample_vulnerable_cert.pem --cbom-summary

# Audit hardened samples (exit code 0)
python3 pqc_readiness_mini.py sample_hardened_tls.conf sample_hardened_cert.pem --format json
```

## Run Unit Tests (54 Automated Tests)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_pqc_readiness_mini.py -v
```

## Need Full Enterprise Coverage?

- **PostQuantumPQCReadinessGuard Pro (`LS-103`, `$89` One-Time)**: All **30 rules (`PQC001`–`PQC030`)**, Java `java.security` & OpenSSL `openssl.cnf` auditing, full **CycloneDX 1.6 `--cbom-out`**, `--policy` JSON overrides, Executive HTML & **SARIF 2.1.0**.
- **100th Centennial 800-SKU Enterprise 200-Seat Crown Suite (`LS-100`, `$699` One-Time = `$3.50/seat`)**: 200 perpetual seats across your entire engineering organization.

Explore all tools at **https://laabe-studio.pages.dev/**
