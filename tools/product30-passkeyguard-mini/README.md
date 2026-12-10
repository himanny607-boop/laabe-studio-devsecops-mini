# PasskeyGuard Mini — Free Zero-Dependency Offline WebAuthn & CBOR Fast Scanner

**Product 30 (Gumroad Milestone #30!)** | **Price:** `$0+` (Free Forever, MIT License) | **Runtime:** Python 3.11+ Standard Library Only (`0` Pip Dependencies)
**Vendor:** QuanTong Master Inc (Brand: Laabe Studio) | **Catalog:** https://laabe-studio.pages.dev/

---

## What It Does

`passkeyguard_mini.py` is a drop-in, single-file Python 3.11+ CLI with a built-in pure-Python RFC 8949 CBOR decoder that audits WebAuthn, FIDO2, and Passkey ceremony payloads **100% offline** (zero pip dependencies, air-gapped CI ready) and catches 8 high-impact authentication defects immediately:

- `PGM001` — `rpIdHash` does not match `SHA-256(expectedRpId)` (phishing / RP binding failure)
- `PGM002` — Non-HTTPS `origin` or origin hostname outside Relying Party domain
- `PGM003` — `challenge` missing, `< 128` bits, predictable/low-entropy, or replayed across ceremonies
- `PGM004` — `UP` (User Present) flag unset or illegal WebAuthn L3 backup flags (`BS=1` while `BE=0`)
- `PGM005` — `UV` (User Verified) flag unset during passkey ceremony
- `PGM006` — `signCount` clone / rollback detection against `previousSignCount`
- `PGM007` — Deprecated COSE SHA-1 algorithm (`RS1 -65535`) or weak RSA public key (`< 2048` bits)
- `PGM008` — Deprecated attestation format (`fido-u2f`/`android-safetynet`), unauthorized `crossOrigin`, or `AT` flag conflict

Outputs **Text**, **JSON**, or **Markdown** reports plus `--strict` CI exit codes.

## Quick Start

```bash
# 1. Scan the bundled sample WebAuthn/CBOR fixture (triggers all 8 checks immediately)
python3 passkeyguard_mini.py sample_passkeys.json

# 2. Export Markdown report and enforce --strict CI exit code
python3 passkeyguard_mini.py sample_passkeys.json --format markdown --strict --out PASSKEY_REPORT.md

# 3. Export JSON report with custom RP override
python3 passkeyguard_mini.py sample_passkeys.json --rp-id auth.laabe.example --format json

# 4. List all 8 built-in rules
python3 passkeyguard_mini.py --rules
```

## Run the Automated Tests (30 Unit Tests)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_passkeyguard_mini.py -v
```

## Upgrade to Pro & Enterprise (One-Time Perpetual Licenses — Zero Recurring Fees)

When your IAM, security, or platform engineering team needs full 26-rule WebAuthn/FIDO2 governance, SARIF 2.1.0 Code Scanning, and SLSA v1.0 supply-chain provenance verification:

1. **PasskeyGuard Pro (`LS-47`, `$89` One-Time)**: Expands to **26 production WebAuthn / FIDO2 / CBOR rules (`PG001`–`PG026`)**, full RFC 8949 canonical CBOR & duplicate-key strictness, `AAGUID` vendor directory & allow/block lists, hardware-bound vs synced (`BE`/`BS`) enforcement, `topOrigin` allowlists, `packed`/`tpm`/`android-key`/`apple` attestation statement validation, `clientDataHash` tamper checks, raw `.cbor` inspection, custom JSON policy files, **SARIF 2.1.0** for GitHub Code Scanning, and **66 automated unit tests**.
2. **SLSAProof Pro (`LS-48`, `$99` One-Time)**: Zero-dependency offline **SLSA v1.0 / in-toto v1 / DSSE** provenance auditor (**26 rules `SP001`–`SP026`**) with automated **SLSA Build L0–L3** level rating, DSSE PAE verification, 64-hex SHA-256 subject checks, trusted builder allowlists, 40-hex Git commit SHA pinning, **SARIF 2.1.0**, and **66 automated unit tests**.
3. **Laabe Complete Enterprise Vault (`LS-34`, `$299` One-Time, 25-Seat Corporate License)**: Unlock PasskeyGuard Pro, SLSAProof Pro, and our entire Laabe Studio DevSecOps CLI suite for up to **25 engineers** under one perpetual corporate license at **https://laabe-studio.pages.dev/**.
