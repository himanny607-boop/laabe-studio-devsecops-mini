# GitHubActions Mini (Product 37 — Free MIT Edition)

**Single-File Zero-Dependency Offline GitHub Actions Supply-Chain Scanner**  
*Built by QuanTong Master Inc (Brand: Laabe Studio) — https://laabe-studio.pages.dev/*

Catch the top 8 catastrophic GitHub Actions CI/CD vulnerabilities (`GHAM001`–`GHAM008`) in milliseconds with **zero `PyYAML`**, **zero `pip install`**, and **100% offline execution**.

## 8 Core Rules Included

| Rule | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `GHAM001` | HIGH | CWE-829 | Third-party Action not pinned to a 40-hex commit SHA |
| `GHAM002` | CRITICAL | CWE-94 | `pull_request_target` checks out untrusted PR head code |
| `GHAM003` | CRITICAL | CWE-78 | Untrusted `${{ github.event.* }}` interpolated inside `run:` |
| `GHAM004` | CRITICAL | CWE-250 | Workflow or job grants `permissions: write-all` |
| `GHAM005` | HIGH | CWE-276 | Missing explicit least-privilege `permissions:` block |
| `GHAM006` | HIGH | CWE-284 | `self-hosted` runner exposed to untrusted PR/comment trigger |
| `GHAM007` | CRITICAL | CWE-200 | Secrets echoed, curled, or dumped via `toJSON(secrets)` |
| `GHAM008` | HIGH | CWE-829 | Remote script piped into shell (`curl/wget | bash`) |

## Quick Start

```bash
# 10-second built-in vulnerable workflow demo
python3 ghaguard_mini.py --demo --strict

# Audit sample vulnerable vs hardened workflows
python3 ghaguard_mini.py sample_vulnerable_workflow.yml
python3 ghaguard_mini.py sample_hardened_workflow.yml --strict

# Scan your repo's workflows as JSON
python3 ghaguard_mini.py .github/workflows/ --format json

# Run all 35 offline unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_ghaguard_mini.py -v
```

## Upgrade to Pro & Enterprise

- **GitHubActionsGuard Pro (`LS-65`, `$99` One-Time)**: All **28 rules (`GHA001`–`GHA028`)**, `--emit-pinned` automatic 40-hex SHA pinning, OIDC / artifact / cache poisoning checks, custom `--policy`, and **SARIF 2.1.0** for GitHub Code Scanning.
- **Laabe Complete 500-SKU Enterprise Master Vault (`LS-57`, `$399` One-Time / 25 Seats)**: Includes `LS-65` plus our entire 500-SKU DevSecOps CLI suite.
- Visit: https://laabe-studio.pages.dev/
