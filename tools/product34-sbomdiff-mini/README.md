# SBOMDiff Mini — Free Zero-Dependency CycloneDX SBOM Fast Diff Scanner (`$0+`)

**Gumroad Product #34** | **License:** MIT (Free Forever) | **Runtime:** Python `>=3.11` | **Dependencies:** `0`
**Vendor:** QuanTong Master Inc (Brand: Laabe Studio) — https://laabe-studio.pages.dev/

## What It Does

`sbomdiff_mini.py` is a single-file, zero-dependency Python 3.11+ CLI that diffs two **CycloneDX JSON** SBOMs 100% offline and catches the **8 most dangerous supply-chain & license regressions** (`SBM001`–`SBM008`):

1. `SBM001` — Silent package downgrade (SemVer regression)
2. `SBM002` — Cryptographic hash mismatch on identical version (tampering signal)
3. `SBM003` — Strong copyleft (`AGPL`/`GPL`/`SSPL`) license introduced
4. `SBM004` — Permissive-to-copyleft license drift
5. `SBM005` — Missing or `NOASSERTION` license metadata
6. `SBM006` — Missing SHA-256/SHA-512 hash or weak MD5/SHA-1 only
7. `SBM007` — Missing canonical Package URL (`purl`)
8. `SBM008` — Major breaking version jump or unpinned version (`latest`, `*`, `^`)

## Quick Start

```bash
# Diff baseline vs insecure target CycloneDX SBOM
python3 -B sbomdiff_mini.py sample_baseline_cdx.json sample_target_cdx.json

# Diff baseline vs clean target with CI strict gate
python3 -B sbomdiff_mini.py sample_baseline_cdx.json sample_clean_target_cdx.json --strict

# Export JSON or Markdown
python3 -B sbomdiff_mini.py sample_baseline_cdx.json sample_target_cdx.json --format markdown

# Run all 30 automated unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_sbomdiff_mini.py -v
```

## Upgrade to Full Pro & 500-SKU Enterprise Power

- **SBOMDiff Pro (`LS-55`, `$89` One-Time)**: **26 rules (`SB001`–`SB026`)**, full **CycloneDX 1.4–1.6 ↔ SPDX 2.2–2.3** cross-format normalization, typosquatting/homoglyph detection, NTIA minimum elements, VEX/CVE checks, custom `policy.json`, and **SARIF 2.1.0**.
- **IAMLeastPriv Pro (`LS-56`, `$99` One-Time)**: **26 AWS/GCP/Terraform IAM least-privilege rules**, privilege escalation chain detector, and automated least-privilege policy generator.
- **Laabe Complete 500-SKU Half-Thousand Enterprise Master Vault (`LS-57`, `$399` One-Time, 25 Seats)**: All 56 Pro tools directory, 25-seat HMAC/SQLite WAL governance ledger, unified **SARIF 2.1.0 Aggregator**, and **Executive HTML5 Audit Dashboard**.
