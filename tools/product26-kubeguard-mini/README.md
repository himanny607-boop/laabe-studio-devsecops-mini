# KubeGuard Mini — Free Zero-Dependency Kubernetes YAML Security Scanner

**Product 26** | **Price:** `$0+` (Free Forever, MIT License) | **Runtime:** Python 3.11+ Standard Library Only (`0` Pip Dependencies)
**Vendor:** QuanTong Master Inc (Brand: Laabe Studio) | **Catalog:** https://laabe-studio.pages.dev/

---

## What It Does

`kubeguard_mini.py` is a single-file, zero-dependency Python CLI that parses multi-document Kubernetes YAML manifests offline (no PyYAML or `kubectl` required) and catches 8 critical misconfigurations before they hit your cluster:

- `KGM001` — Privileged containers (`securityContext.privileged: true`)
- `KGM002` — Host namespace sharing (`hostNetwork`, `hostPID`, `hostIPC`)
- `KGM003` — `hostPath` node filesystem mounts
- `KGM004` — Containers running as root (`runAsUser: 0`) or missing `runAsNonRoot: true`
- `KGM005` — Mutable `:latest` or untagged container images
- `KGM006` — Missing CPU/memory `requests` or `limits`
- `KGM007` — RBAC `ClusterRole` / `Role` wildcard `*` permissions
- `KGM008` — `ClusterRoleBinding` / `RoleBinding` granting `cluster-admin`

Outputs **Text**, **JSON**, or **Markdown** reports plus `--strict` CI exit codes.

## Quick Start

```bash
# 1. Run against the bundled sample manifest
python3 kubeguard_mini.py sample_k8s.yaml

# 2. Enforce strict CI gate and export Markdown
python3 kubeguard_mini.py ./k8s-manifests --format markdown --strict --out K8S_REPORT.md

# 3. Export JSON output for automation scripts
python3 kubeguard_mini.py sample_k8s.yaml --format json
```

## Run the Automated Tests (26 Unit Tests)

```bash
python3 -m unittest test_kubeguard_mini.py -v
```

## Upgrade to Pro & Enterprise (One-Time Perpetual Licenses — Zero Recurring Fees)

When your platform team needs full Pod Security Standards (Restricted & Baseline), deep RBAC risk scoring, GitHub Code Scanning SARIF, or API contract governance:

1. **KubeGuard Pro (`LS-39`, `$89` One-Time)**: Full **22-rule** Kubernetes security engine (`KG001`–`KG022`), Pod Security Standards (**Baseline** & **Restricted**) compliance pass/fail, dangerous Linux capabilities, `allowPrivilegeEscalation`, `readOnlyRootFilesystem`, `seccompProfile`, hardcoded env secrets, RBAC `secrets`/`pods/exec`/`escalate`/`impersonate` checks, custom JSON policies, **SARIF 2.1.0**, and **50 unit tests**.
2. **OpenAPIGate Pro (`LS-40`, `$99` One-Time — 40th Flagship)**: Zero-dependency OpenAPI 3.0/3.1 JSON & YAML validator, 11-category cross-version breaking-change diff engine, SARIF/Markdown/JSON reports, and offline deterministic mock generator (**50 unit tests**).
3. **Laabe Complete 300-SKU Enterprise Vault (`LS-34`, `$299` One-Time, 25-Seat Corporate License)**: Unlock KubeGuard Pro, OpenAPIGate Pro, and our complete 300-SKU engineering suite for up to 25 engineers at **https://laabe-studio.pages.dev/**.
