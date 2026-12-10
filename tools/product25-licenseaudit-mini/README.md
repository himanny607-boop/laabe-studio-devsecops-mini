# LicenseAudit Mini — Free Zero-Dependency OSS License & Copyleft Scanner

**Product 25** | **Price:** `$0+` (Free Forever, MIT License) | **Runtime:** Python 3.11+ Standard Library Only
**Vendor:** QuanTong Master Inc (Brand: Laabe Studio) | **Catalog:** https://laabe-studio.pages.dev/

---

## What It Does

`licenseaudit_mini.py` is a single-file, zero-dependency Python CLI that scans `package.json`, `requirements.txt`, and `pyproject.toml` files to give you an instant OSS license compliance check:

- Counts total dependencies across manifests (with optional `--include-dev`)
- Normalizes SPDX identifiers, aliases, and PyPI Trove classifiers
- Classifies licenses into **Permissive**, **Weak-Copyleft**, **Strong-Copyleft**, and **Unknown** tiers
- Flags **GPL / AGPL / LGPL / MPL / SSPL** copyleft alerts with file & line locations
- Outputs **Text**, **JSON**, or **Markdown** reports plus `--strict` CI exit codes

## Quick Start

```bash
# Scan current repository
python3 licenseaudit_mini.py .

# Export Markdown report with strict CI gate
python3 licenseaudit_mini.py . --format markdown --strict --out LICENSE_SUMMARY.md

# Export JSON report without built-in hints
python3 licenseaudit_mini.py requirements.txt --format json --no-hints
```

## Run the Automated Tests (24 Unit Tests)

```bash
python3 -m unittest test_licenseaudit_mini.py -v
```

## Upgrade to Pro & Enterprise

- **LicenseAudit Pro (`LS-37`, `$89`)**: Adds `Cargo.toml` + `go.mod`, full SPDX `WITH` exception & nested expression parsing, custom JSON policy files (`allow_licenses` / `deny_licenses` / `allow_packages`), **CycloneDX 1.5 JSON SBOM**, **SPDX 2.3 JSON SBOM**, and **SARIF 2.1.0** CI output.
- **DockerLint Pro (`LS-38`, `$99`)**: Zero-dependency Dockerfile & `docker-compose.yml` security & bloat auditor with 19 rules, 0–100 scoring, and SARIF 2.1.0 output.
- **Laabe Complete 300-SKU Enterprise Vault (`LS-34`, `$299`, 25-Seat License)**: Complete developer toolkit suite at https://laabe-studio.pages.dev/.
