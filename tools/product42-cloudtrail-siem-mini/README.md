# CloudTrailSIEM Mini (`Product42`) — Free Zero-Dependency AWS CloudTrail Threat Scanner

> **License**: MIT Open Source (`$0+` PWYW)  
> **Vendor**: QuanTong Master Inc (Brand: Laabe Studio) · https://laabe-studio.pages.dev/

## Overview

**CloudTrailSIEM Mini** is a single-file, **100% pure Python 3.11+ zero-dependency** AWS CloudTrail audit log scanner (`cloudtrail_mini.py`). Drop it into any incident-response workstation or CI job to catch the 8 deadliest CloudTrail attack & log-tampering signals offline — no `boto3`, no `pip install`, no AWS credentials, and zero SIEM ingest bills.

## 8 Core Detection Rules (`CTDM001`–`CTDM008`)

| Rule | Severity | MITRE ATT&CK | Detects |
| :--- | :---: | :--- | :--- |
| `CTDM001` | CRITICAL | `T1562.008` | `StopLogging` / `DeleteTrail` CloudTrail log tampering |
| `CTDM002` | CRITICAL | `T1078.004` | AWS Root account API or console activity |
| `CTDM003` | CRITICAL | `T1078` | Console login without MFA (`MFAUsed=No`) |
| `CTDM004` | HIGH | `T1098.001` | `CreateAccessKey` minted for another user or Root |
| `CTDM005` | CRITICAL | `T1098.003` | `AdministratorAccess` / `IAMFullAccess` / wildcard inline policy escalation |
| `CTDM006` | CRITICAL | `T1485` | AWS KMS `ScheduleKeyDeletion` / `DisableKey` (ransomware impact) |
| `CTDM007` | CRITICAL | `T1530` | S3 `PutBucketPolicy` (`Principal:*`), public ACL, or `DeletePublicAccessBlock` |
| `CTDM008` | CRITICAL | `T1562.007` | SecurityGroup `0.0.0.0/0` or `::/0` ingress on SSH/RDP/DB/all-ports |

## Quick Start

```bash
python3 -B cloudtrail_mini.py --list-rules
python3 -B cloudtrail_mini.py sample_attack_cloudtrail.jsonl --fail-on HIGH
python3 -B cloudtrail_mini.py sample_benign_cloudtrail.jsonl --format markdown
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_cloudtrail_mini.py -v
```

## Upgrade to Pro & Enterprise

- **CloudTrailSIEMGuard Pro (`LS-79`, `$89`)**: All **28 MITRE ATT&CK rules (`CTD001`–`CTD028`)** including GuardDuty/Config/SecurityHub evasion, cross-account `AssumeRole`, snapshot exfiltration, GPU cryptojacking, brute-force & `AccessDenied` recon bursts, **forensic timeline reconstruction (`--timeline`)**, custom Detection-as-Code `--policy`, HTML reports, and native **SARIF 2.1.0**.
- **Complete 600-SKU Enterprise Master Vault (`LS-72`, `$499`, 50 Seats)**: Perpetual 50-seat commercial license to all 600 DevSecOps CLIs, playbooks & compliance toolkits at https://laabe-studio.pages.dev/
