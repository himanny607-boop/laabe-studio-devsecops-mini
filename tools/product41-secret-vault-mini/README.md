# SecretVault Mini (`Product41` — Free MIT Edition)

**Single-File, Zero-Dependency Offline HashiCorp Vault HCL & AWS KMS Policy Security Scanner**

- **Pure Python 3.11+ Standard Library** — single file `vault_mini.py`, zero `pip install`, zero Vault/AWS API tokens required.
- **8 Core Security Rules (`VLTM001`–`VLTM008`)**:
  - `VLTM001` (CRITICAL): Vault wildcard root path (`path "*"` / `"/*"`)
  - `VLTM002` (CRITICAL): Vault unscoped `sudo` on `sys/*` / `auth/*`
  - `VLTM003` (HIGH): Vault `sys/raw/*` direct storage or `sys/policies/*` escalation
  - `VLTM004` (HIGH): Vault broad `secret/*` / `kv/*` read+list+delete access
  - `VLTM005` (CRITICAL): AWS KMS wildcard `Principal: "*"` without Condition guard
  - `VLTM006` (CRITICAL): AWS KMS `kms:*` for non-root IAM principals
  - `VLTM007` (HIGH): AWS KMS `PutKeyPolicy` / `ScheduleKeyDeletion` / `DisableKey` broad exposure
  - `VLTM008` (HIGH): AWS KMS `Decrypt` / `ReEncrypt*` missing `kms:ViaService` or `kms:EncryptionContext`
- Includes vulnerable & hardened sample fixtures + **40 offline unit tests (100% PASS)**.

## Quick Start

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B vault_mini.py sample_vulnerable_vault.hcl sample_vulnerable_kms.json
PYTHONDONTWRITEBYTECODE=1 python3 -B vault_mini.py sample_hardened_vault.hcl sample_hardened_kms.json --format markdown
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_vault_mini.py -v
```

## Upgrade to Full Pro & Enterprise Editions

- **SecretVaultGuard Pro (`LS-76`, `$89` one-time)**: Upgrades to **28 rules (`VLT001`–`VLT028`)** covering Vault HCL + AWS KMS rotation/grants/cross-account + `.env`/CI high-entropy secrets & 90-day rotation SLAs, built-in **`--redact`** secret masking engine, and **SARIF 2.1.0** + HTML reports (86 unit tests).
- **Complete 600-SKU Enterprise Master Vault (`LS-72`, 50 Seats, `$499` one-time)**: 50 perpetual commercial seats unlocking the entire Laabe Studio DevSecOps catalog at https://laabe-studio.pages.dev/
