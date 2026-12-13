# GHACICDGuard Mini (MIT Open-Source Companion for `LS-157` `$19`)

Zero-dependency Python 3.11+ offline validator checking **8 core rules (`GHAM001`–`GHAM008`)** for GitHub Actions workflows: 40-hex commit SHA pinning, top-level `permissions:` least privilege, `pull_request_target` head checkout, untrusted `${{ github.event.* }}` script injection, `persist-credentials: false`, `curl|bash` remote pipes, secret echo leaks, and `secrets: inherit`.

> Need all **20 Production SHA-Pinned Hardened Workflows (OIDC, SLSA L3, CycloneDX SBOM, CodeQL, Cosign) + 24-Rule `gha_supplychain_guard_cli.py` (`GHA001`–`GHA024`) + SARIF 2.1.0/HTML & QuickStart PDF**?
> Upgrade to **`LS-157` (`$19` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B gha_cicd_guard_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
