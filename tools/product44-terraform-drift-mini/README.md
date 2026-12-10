# TerraformDrift Mini (`Product44`) — Free Zero-Dependency Terraform State & Drift Scanner

**100% Pure Python 3.11+ Single-File MIT CLI** — catches plaintext `.tfstate` credential leaks, unencrypted/local backends, destructive `delete`/`replace` plans on databases/KMS/S3, out-of-band drift, and wildcard IAM/SSH exposure completely offline.

## Quick Start

```bash
# Scan Terraform .tfstate, plan.json, and .tf files
python3 terraform_drift_mini.py sample_vulnerable.tfstate sample_vulnerable_plan.json sample_vulnerable.tf

# Scan hardened samples (100/100 A+ PASS)
python3 terraform_drift_mini.py sample_hardened.tfstate sample_hardened_plan.json sample_hardened.tf

# JSON or Markdown output
python3 terraform_drift_mini.py sample_vulnerable_plan.json --format json
python3 terraform_drift_mini.py sample_vulnerable.tf --format markdown

# List all 8 core rules (TFDM001-TFDM008)
python3 terraform_drift_mini.py --list-rules
```

## Upgrade Ladder (Pro & 100-Seat Enterprise)

| Feature | TerraformDrift Mini (`$0+` MIT) | **TerraformDriftGuard Pro (`LS-85`, `$89`)** | **700-SKU 100-Seat Enterprise Ultimate Suite (`LS-87`, `$599`)** |
| :--- | :---: | :---: | :---: |
| Pure Python 3 Zero Dependencies | ✅ | ✅ | ✅ |
| Terraform Audit Rules | 8 Core (`TFDM001`–`TFDM008`) | **28 Full Rules (`TFD001`–`TFD028`)** | **36 Enterprise Rules + 700-SKU Suite** |
| Custom `--policy` Overrides & Redaction | ❌ | ✅ | ✅ |
| Native **SARIF 2.1.0** + Executive HTML | Text / JSON / MD | ✅ (SARIF 2.1.0 + HTML) | ✅ (Multi-Tool SARIF Merger + Dark-Gold HTML) |
| Commercial Seats | MIT Open Source | 1 Solo Pro Seat (`$89`) | **100 Perpetual Enterprise Seats (`$5.99/seat`)** |

Explore Pro & Enterprise editions at **https://laabe-studio.pages.dev/**.

## Run Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_terraform_drift_mini.py -v
```
