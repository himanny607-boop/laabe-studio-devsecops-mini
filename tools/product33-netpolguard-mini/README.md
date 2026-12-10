# NetPolGuard Mini (Gumroad Product #33 — Free MIT Edition)

**Single-File Zero-Dependency Offline Kubernetes NetworkPolicy Fast Scanner**

- **Version:** `1.0.0` | **License:** MIT (Free Forever)
- **Runtime:** Python `>= 3.11` Standard Library Only (`0` pip dependencies, no `PyYAML`, no `kubectl`)
- **Vendor:** QuanTong Master Inc (Brand: Laabe Studio) — https://laabe-studio.pages.dev/

---

## 8 Core High-Impact Rules (`NPM001`–`NPM008`)

1. `NPM001` [CRITICAL] — Missing Namespace Default-Deny Ingress/Egress Policy
2. `NPM002` [CRITICAL] — Wildcard Allow-All Ingress/Egress (`from: [{}]`, `to: [{}]`, `ingress: [{}]`)
3. `NPM003` [CRITICAL] — AND vs OR `namespaceSelector` + `podSelector` Cross-Namespace Leak Trap
4. `NPM004` [CRITICAL] — CoreDNS UDP/TCP 53 Egress Deadlock
5. `NPM005` [CRITICAL] — Public `0.0.0.0/0` Exposure Without RFC1918 Private CIDR `except`
6. `NPM006` [CRITICAL] — Cloud Metadata Service (`169.254.169.254/32`) Not Blocked in Egress
7. `NPM007` [HIGH] — High-Risk Admin/Database Port (`22/2375/5432/6379/3306/27017`) Exposed Broadly
8. `NPM008` [HIGH] — Missing Explicit `policyTypes` or Unrestricted `ports`

## Quick Start

```bash
# Scan the insecure sample (triggers all 8 rules)
python3 netpolguard_mini.py sample_insecure_netpol.yaml

# Scan the hardened zero-trust sample (100/100 Grade A)
python3 netpolguard_mini.py sample_hardened_netpol.yaml --strict

# Export JSON or Markdown
python3 netpolguard_mini.py sample_insecure_netpol.yaml -f markdown

# Run all 30 automated unit tests offline
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_netpolguard_mini.py -v
```

## Upgrade to Pro & Enterprise (One-Time Perpetual Licenses)

- **NetPolGuard Pro (`LS-53`, `$89`)**: 24 production rules (`NP001`–`NP024`), Pod/Namespace Label-Selector Zero-Trust Reachability Matrix Simulator (`matchLabels` + `matchExpressions`), custom JSON policy, **SARIF 2.1.0**, and 65 automated unit tests.
- **GraphQLShield Pro (`LS-54`, `$99`)**: Hand-written GraphQL SDL & Query AST parser with 24 DoS & security rules (`GQ001`–`GQ024`) catching circular fragment bombs, alias brute-force batching, complexity budgets, directive overloading, and `.ts`/`.py` embedded injection.
- **Laabe Complete Enterprise Vault (`LS-34`, `$299`, 25 Seats)**: All **54** Laabe Studio DevSecOps CLIs under one perpetual corporate license at https://laabe-studio.pages.dev/.
