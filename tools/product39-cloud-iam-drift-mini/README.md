# CloudIAMDrift Mini (`Product39`, Free MIT Open Source)

**Free Zero-Dependency Offline Multi-Cloud (AWS / GCP / Azure) IAM Risk Scanner**

- **Single-File Pure Python 3.11+**: `iam_drift_mini.py` — 0 external pip packages, 0 cloud credentials needed, 100% offline.
- **8 Core Multi-Cloud Rules (`IAMM001`–`IAMM008`)**:
  - `IAMM001`: AWS wildcard administrator policy (`Action: "*"` on `Resource: "*"`)
  - `IAMM002`: AWS IAM privilege escalation (`iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy`)
  - `IAMM003`: AWS public wildcard trust or resource `Principal: "*"`
  - `IAMM004`: AWS cross-account trust missing `sts:ExternalId` (Confused Deputy)
  - `IAMM005`: AWS unrestricted `kms:Decrypt` / `secretsmanager:GetSecretValue` on `*`
  - `IAMM006`: GCP public IAM binding (`allUsers` / `allAuthenticatedUsers`)
  - `IAMM007`: GCP primitive `roles/owner` or `roles/editor` binding
  - `IAMM008`: Azure custom role wildcard `Actions: ["*"]` or broad permanent `Owner`
- **Outputs**: `text`, `json`, `markdown` + `--fail-on` CI gate.
- **Verification**: 38 offline unit tests (100% PASS) + vulnerable & hardened multi-cloud JSON samples.

## Quick Start

```bash
python3 iam_drift_mini.py --list-rules
python3 iam_drift_mini.py sample_vulnerable_iam.json --fail-on high
python3 iam_drift_mini.py sample_hardened_iam.json --format markdown
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Upgrade When You Need Full Enterprise Protection

- **CloudIAMDriftGuard Pro (`LS-71`, `$99` one-time)**: Full **28 rules (`IAMD001`–`IAMD028`)**, cross-version **`--baseline` permission drift diff engine**, `PermissionsBoundary` & MFA audits, Compute+PassRole escalation chains, custom `--policy` allowlists, and **native SARIF 2.1.0**.
- **Complete 600-SKU Enterprise Master Vault (`LS-72`, 50 Seats, `$499` one-time)**: Perpetual 50-seat corporate license unlocking all 600+ DevSecOps assets, multi-tool SARIF aggregator, and executive compliance dashboard.
- Visit: https://laabe-studio.pages.dev/
