# SovereignGDPR Mini (`Product48` · Free `$0+` MIT)

> **Zero-Dependency Single-File EU Data Residency, KMS & Cross-Border Transfer Scanner for Terraform**  
> Built by **Laabe Studio (QuanTong Master Inc)** · `https://laabe-studio.pages.dev/`

## Quick Start

```bash
# List all 8 EU Data Residency & GDPR Terraform rules (SCGM001-SCGM008)
python3 sovereign_gdpr_mini.py --list-rules

# Scan vulnerable AWS & Multi-Cloud EU Terraform files
python3 sovereign_gdpr_mini.py sample_vulnerable_aws_eu.tf sample_vulnerable_multicloud_eu.tf --fail-on HIGH

# Scan hardened EU sovereign Terraform files (100/100 A+)
python3 sovereign_gdpr_mini.py sample_hardened_aws_eu.tf sample_hardened_multicloud_eu.tf --format markdown

# Run all 54 offline unit tests
python3 -m unittest test_sovereign_gdpr_mini.py -v
```

## Included Rules (`SCGM001`–`SCGM008`)

1. `SCGM001` [CRITICAL] Non-EU AWS Region Detected in Terraform
2. `SCGM002` [CRITICAL] Non-EU GCP or Azure Location Detected in Terraform
3. `SCGM003` [CRITICAL] Cross-Region Replication or Replica Targets Non-EU Region
4. `SCGM004` [CRITICAL] Storage or Database Missing Encryption-at-Rest or EU CMK (BYOK)
5. `SCGM005` [CRITICAL] Public Bucket Access Enabled or Public Access Block Disabled
6. `SCGM006` [HIGH] KMS Automatic Key Rotation Disabled or Wildcard Policy Principal
7. `SCGM007` [HIGH] Insecure Cross-Border Transfer Endpoint (HTTP / Legacy TLS / Non-EU Telemetry)
8. `SCGM008` [MEDIUM] Missing Retention Lifecycle Limit or Excessive Log Retention (> 365 Days)

## Upgrade Paths

- **SovereignCloudGDPRGuard Pro (`LS-97`, `$89` One-Time)**: All **28 EU GDPR & Schrems II rules (`SCG001`–`SCG028`)**, HYOK/XKS checks, Art. 28 DPA/SCC/TIA validation, EU IBAN/email/IPv4 log PII scanner, Art. 17 DSAR erasure, `--policy` overrides, GDPR Domain Matrix, Executive HTML & **SARIF 2.1.0**.
- **700-SKU Enterprise 100-Seat DevSecOps Ultimate Suite (`LS-87`, `$599` = `$5.99/seat`)**: Equip up to 100 engineers across your entire organization with our full DevSecOps & compliance suite at **https://laabe-studio.pages.dev/**.
