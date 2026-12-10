# GitLabArgoCD Mini (Product 54) — Free Zero-Dependency GitLab CI, ArgoCD & Helm Scanner

> **Single-File Pure Python 3.11+ MIT Scanner (`$0+` PWYW) — 8 Core Rules (`GLGM001`–`GLGM008`)**  
> Vendor: **QuanTong Master Inc (Brand: Laabe Studio)** | Website: https://laabe-studio.pages.dev/

## What It Catches Offline (Zero GitLab/ArgoCD API Keys Required)

- `GLGM001` (CRITICAL): GitLab CI `privileged: true` or `docker:dind` without TLS (`DOCKER_TLS_CERTDIR: ""`)
- `GLGM002` (CRITICAL): Hardcoded `glpat-`/AWS secrets, `masked: false` variables, or `CI_DEBUG_TRACE: "true"`
- `GLGM003` (HIGH): Production deploy jobs missing protected branch / `when: manual` gate or `environment:`
- `GLGM004` (CRITICAL): Remote `curl | sh` script pipes or unpinned remote `include:` (`main`/`master`/`HEAD`)
- `GLGM005` (CRITICAL): ArgoCD `AppProject` wildcard `clusterResourceWhitelist: '*'` or wildcard `sourceRepos`/`destinations`
- `GLGM006` (HIGH): ArgoCD missing `namespaceResourceBlacklist` or automated `prune: true` without `allowEmpty: false`
- `GLGM007` (CRITICAL): Container image using `:latest` or missing immutable `@sha256:` digest pin
- `GLGM008` (CRITICAL): Helm `values.yaml` running `privileged: true`, `runAsNonRoot: false`, or `runAsUser: 0`

## Quick Start

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B gitlab_argocd_mini.py sample_vulnerable_gitlab_ci.yml sample_vulnerable_argocd.yml
PYTHONDONTWRITEBYTECODE=1 python3 -B gitlab_argocd_mini.py sample_hardened_gitlab_ci.yml sample_hardened_argocd.yml
PYTHONDONTWRITEBYTECODE=1 python3 -B gitlab_argocd_mini.py sample_vulnerable_gitlab_ci.yml --format markdown
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_gitlab_argocd_mini.py -v
```

## Upgrade Paths (Full GitOps & 300-Seat Enterprise Governance)

| Edition | SKU | Price | Highlights |
| :--- | :---: | :---: | :--- |
| **GitLabArgoCD Mini (This Pack)** | `Product54` | `$0+` (MIT) | 8 Core Rules (`GLGM001`–`GLGM008`), Text / JSON / Markdown |
| **GitLabCIAndArgoCDGitOpsSupplyChainGuard Pro** | **`LS-117`** | **`$89` One-Time** | **All 30 Rules (`GLG001`–`GLG030`)**, OIDC `id_tokens`, Cosign/SBOM, Helm PSS, `--policy`, Executive HTML & **SARIF 2.1.0** |
| **900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite** | **`LS-115`** | **`$799` (`$2.66/seat`)** | **36 Cross-Domain Rules across 6 Domains & 5 Compliance Frameworks** (`--compliance-matrix`, `--org-rollout`, 300 Perpetual Seats) |

Visit https://laabe-studio.pages.dev/ to upgrade.
