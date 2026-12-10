# KubeRBAC Mini — Free Zero-Dependency Offline Kubernetes RBAC Scanner (`Product36`)

**Price:** `$0+` (Free Forever, MIT License) | **Dependencies:** `0` (Pure Python 3.11+ Standard Library, Zero `PyYAML`) | **Tests:** `34` Automated Unit Tests PASS

Scan multi-document Kubernetes RBAC YAML/JSON manifests (`Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`, `ServiceAccount`) offline in under 10 milliseconds to catch the 8 highest-impact privilege escalation vectors (`KRBM001`–`KRBM008`).

## Quick Start

```bash
# Instant built-in demo scan
python3 kuberbac_mini.py --demo

# Audit the vulnerable sample (hits all 8 rules)
python3 kuberbac_mini.py sample_vulnerable_rbac.yaml --strict

# Audit the hardened sample (Grade A+, 100/100)
python3 kuberbac_mini.py sample_hardened_rbac.yaml --strict

# Export JSON or Markdown for PR reviews
python3 kuberbac_mini.py sample_vulnerable_rbac.yaml --format markdown

# List all 8 built-in rules
python3 kuberbac_mini.py --list-rules
```

## Run Offline Unit Tests

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_kuberbac_mini.py -v
```

## Upgrade for Full 28-Rule Protection, Escalation Path Graph & SARIF 2.1.0
- **KubeRBACGuard Pro (`LS-63`, `$99` One-Time)**: Full **28 rules (`KRB001`–`KRB028`)**, Subject -> Role -> Cross-Namespace Lateral Movement Graph (`--graph`), `nodes/proxy` / CSR / Admission Webhook / CRD / Ephemeral Container checks, custom enterprise policy JSON, and **SARIF 2.1.0**.
- **Laabe Complete 500-SKU Enterprise Master Vault (`LS-57`, `$399` One-Time, 25 Seats)**: Unlock our entire DevSecOps CLI suite + 25-seat perpetual commercial license (`$15.96/seat`).

Visit: https://laabe-studio.pages.dev/
