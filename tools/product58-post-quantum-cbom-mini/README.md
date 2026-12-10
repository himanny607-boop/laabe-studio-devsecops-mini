# PostQuantumCBOM Mini (`Product58` — Free `$0+` MIT Lead Magnet)

**Single-File, Zero-Dependency Pure Python 3 Offline Scanner for Post-Quantum Cryptography (PQC), TLS 1.3 Hybrid KEMs & HNDL Exposure (`PQCM001`–`PQCM008`).**

- **License**: MIT Open Source (`$0+` PWYW)
- **Dependencies**: `0` (Python 3.11+ stdlib only, 100% offline)
- **Rules**: 8 Core Rules (`PQCM001`–`PQCM008`) + Built-In HNDL Quantum Exposure Preview

## Quick Start

```bash
# List all 8 core rules
python3 -B pqc_cbom_mini.py --list-rules

# Scan vulnerable sample configs
python3 -B pqc_cbom_mini.py sample_vulnerable_tls_nginx.conf sample_vulnerable_crypto.py

# Scan hardened PQC configs (100/100 PASS)
python3 -B pqc_cbom_mini.py sample_hardened_pqc_nginx.conf sample_hardened_pqc_crypto.py

# Export JSON or Markdown
python3 -B pqc_cbom_mini.py sample_vulnerable_tls_nginx.conf --format json --fail-on NONE
python3 -B pqc_cbom_mini.py sample_vulnerable_tls_nginx.conf --format markdown --fail-on NONE

# Run automated unit tests (62 tests)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_pqc_cbom_mini.py -v
```

## Upgrade Paths (Dark-Gold Flagship & 300-Seat Enterprise)

| Feature | PostQuantumCBOM Mini (`$0+` MIT) | `LS-128` Dark-Gold Flagship PQC & CBOM Guard Pro (`$129`) | `LS-115` 900th Empire 300-Seat Suite (`$799`) |
| :--- | :---: | :---: | :---: |
| Pure Python 3 Offline Zero-Dep | ✅ | ✅ | ✅ |
| Rules Coverage | 8 Core (`PQCM001`–`PQCM008`) | **32 Full (`PQC001`–`PQC032`) Across 8 Stacks** | **36 Cross-Domain Enterprise Rules** |
| CycloneDX 1.6 CBOM & NIST FIPS | HNDL Exposure Preview | **Full `cbom_engine.py` & `--cbom` CycloneDX 1.6 + FIPS 203/204/205** | **5-Framework Compliance Matrix + 300-Seat Rollout** |
| Executive Reports & CI | Text / JSON / Markdown | **Luxury Dark-Gold HTML + `--policy` + SARIF 2.1.0** | **Dark-Gold Board HTML + HMAC Ledger + SARIF 2.1.0** |

Explore both upgrades at **https://laabe-studio.pages.dev/**
