# GitHubSLSA Mini (`Product59` — Free MIT Open-Source Scanner)

> **Single-File Pure Python 3 Zero-Dependency GitHub Actions OIDC & SLSA Supply-Chain Scanner (`$0+` PWYW / MIT)**  
> 8 Core Rules (`GHAM001`–`GHAM008`) · Offline · Zero Telemetry · 60+ Unit Tests  
> Vendor: **QuanTong Master Inc (Brand: Laabe Studio)** · https://laabe-studio.pages.dev/

## Quick Start

```bash
# Scan GitHub Actions workflow & dependabot.yml
PYTHONDONTWRITEBYTECODE=1 python3 -B github_slsa_mini.py sample_vulnerable_workflow.yml sample_vulnerable_dependabot.yml

# Verify hardened workflow passes CI gate
PYTHONDONTWRITEBYTECODE=1 python3 -B github_slsa_mini.py sample_hardened_workflow.yml sample_hardened_dependabot.yml --format json

# Run unit test suite
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_github_slsa_mini.py -v
```

## Upgrade Paths (Dual-Track Pro & Global Enterprise)

| Edition | Rules & Engine | Pricing |
| :--- | :--- | :---: |
| **GitHubSLSA Mini (`Product59`)** | 8 Core Rules (`GHAM001`–`GHAM008`), Single-File MIT | **`$0+` Free** |
| **GitHub Actions OIDC & Artifact Attestation Guard Pro (`LS-132`)** | **30 Full Rules (`GHA001`–`GHA030`)**, SLSA Provenance JSON verifier, `--policy`, HTML & **SARIF 2.1.0**, 110+ Unit Tests | **`$89` One-Time** |
| **1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault (`LS-130`)** | **40 Cross-Domain Rules (`SOV001`–`SOV040`)**, 8 Security Domains, 7 Global Frameworks (`--compliance-matrix`), 500-Seat Offline HMAC Ledger, `--global-rollout` & `--board-brief` | **`$999` One-Time (`$1.998/seat`)** |

Explore both flagship upgrades at **https://laabe-studio.pages.dev/**.
