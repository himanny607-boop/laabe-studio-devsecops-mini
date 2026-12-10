# Laabe Studio — DevSecOps Mini CLI Suite (MIT Open Source)

Seven single-file, zero-dependency, 100% offline **Python 3.11+ DevSecOps & FinOps security scanners** released under the **MIT License** by **Laabe Studio** (QuanTong Master Inc).

- **Official Website & 284 Free Offline Web Tools**: https://laabe-studio.pages.dev/
- **Full 129 Zero-Dep Pro CLI Suite (Enterprise Rulesets, SARIF/CI Gates & Remediation)**: https://laabe-studio.pages.dev/
- **Release Bundles (`v1.0.0-wave61`)**: Download individual deterministic `.zip` archives on the [Releases](https://github.com/himanny607-boop/laabe-studio-devsecops-mini/releases/tag/v1.0.0-wave61) page.

---

## Included Open-Source CLI Tools (Product 52 – Product 58)

| # | Tool | Directory | Entry Script | Rules | Domain & Offline Scope |
|---|---|---|---|---|---|
| 52 | **PostgresRLS Mini** | [`tools/product52-postgres-rls-mini`](./tools/product52-postgres-rls-mini) | `postgres_rls_mini.py` | `PGRM001`–`PGRM008` | PostgreSQL multi-tenant Row Level Security (RLS), PII column checks & `pg_hba.conf` hardening |
| 53 | **CloudflareWAF Mini** | [`tools/product53-cloudflare-waf-mini`](./tools/product53-cloudflare-waf-mini) | `cloudflare_waf_mini.py` | `CFZM001`–`CFZM008` | Cloudflare WAF rules, Zero Trust Access policies & `cloudflared` tunnel TLS configs |
| 54 | **GitLabArgoCD Mini** | [`tools/product54-gitlab-argocd-mini`](./tools/product54-gitlab-argocd-mini) | `gitlab_argocd_mini.py` | `GLGM001`–`GLGM008` | GitLab CI pipelines, ArgoCD manifests & Helm deployment supply-chain checks |
| 55 | **CloudFinOps Mini** | [`tools/product55-cloud-finops-mini`](./tools/product55-cloud-finops-mini) | `cloud_finops_mini.py` | `FINM001`–`FINM008` | Multi-cloud Terraform (AWS/GCP/Azure) & Kubernetes cost-waste auditing |
| 56 | **VaultHCL Mini** | [`tools/product56-vault-hcl-mini`](./tools/product56-vault-hcl-mini) | `vault_hcl_mini.py` | `VLTM001`–`VLTM008` | HashiCorp Vault `config.hcl`, ACL policies, PKI roles & K8s Vault Agent Injector |
| 57 | **CiliumEBPF Mini** | [`tools/product57-cilium-ebpf-mini`](./tools/product57-cilium-ebpf-mini) | `cilium_ebpf_mini.py` | `EBPM001`–`EBPM008` | Cilium eBPF NetworkPolicies, Falco rules & Tetragon `TracingPolicy` egress blast radius |
| 58 | **PostQuantumCBOM Mini** | [`tools/product58-post-quantum-cbom-mini`](./tools/product58-post-quantum-cbom-mini) | `pqc_cbom_mini.py` | `PQCM001`–`PQCM008` | Post-Quantum Cryptography (PQC), TLS 1.3 hybrid KEM readiness & HNDL exposure |

---

## Requirements

- **Python 3.11+** (Standard library only — **0 third-party packages**, **0 network calls**, **100% air-gapped ready**)

## Quick Start

```bash
git clone https://github.com/himanny607-boop/laabe-studio-devsecops-mini.git
cd laabe-studio-devsecops-mini
```

Run any scanner directly with `python3 -B` (zero `.pyc` bytecode artifacts):

```bash
# Example 1: PostgreSQL RLS & pg_hba.conf
PYTHONDONTWRITEBYTECODE=1 python3 -B tools/product52-postgres-rls-mini/postgres_rls_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B tools/product52-postgres-rls-mini/postgres_rls_mini.py tools/product52-postgres-rls-mini/sample_vulnerable_schema.sql

# Example 2: Cloudflare WAF & Tunnel
PYTHONDONTWRITEBYTECODE=1 python3 -B tools/product53-cloudflare-waf-mini/cloudflare_waf_mini.py --list-rules

# Example 3: GitLab CI & ArgoCD
PYTHONDONTWRITEBYTECODE=1 python3 -B tools/product54-gitlab-argocd-mini/gitlab_argocd_mini.py --list-rules

# Example 4: Cloud FinOps & Kubernetes Cost Waste
PYTHONDONTWRITEBYTECODE=1 python3 -B tools/product55-cloud-finops-mini/cloud_finops_mini.py --list-rules

# Example 5: HashiCorp Vault HCL & PKI
PYTHONDONTWRITEBYTECODE=1 python3 -B tools/product56-vault-hcl-mini/vault_hcl_mini.py --list-rules

# Example 6: Cilium eBPF, Falco & Tetragon
PYTHONDONTWRITEBYTECODE=1 python3 -B tools/product57-cilium-ebpf-mini/cilium_ebpf_mini.py --list-rules

# Example 7: Post-Quantum CBOM & TLS 1.3 Hybrid KEM
PYTHONDONTWRITEBYTECODE=1 python3 -B tools/product58-post-quantum-cbom-mini/pqc_cbom_mini.py --list-rules
```

## Running the Built-In Test Suites

Every tool ships with a standalone `unittest` suite covering vulnerable and hardened fixtures:

```bash
for d in tools/*; do
  echo "=== Testing $d ==="
  (cd "$d" && PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -p "test_*.py")
done
```

## Upgrade to Laabe Studio Pro (129 Zero-Dep CLI Toolkits)

Need expanded 25–40+ enterprise rule packs, SARIF 2.1.0 GitHub Code Scanning output, CI policy gates, compliance mappings (SOC 2 / ISO 27001 / NIST PQC), and automated remediation playbooks?

- Explore the full **129 Zero-Dep Pro CLI Suite** and **284 Free Offline Web Tools** at **https://laabe-studio.pages.dev/**.

## License

Licensed under the [MIT License](./LICENSE). Copyright © QuanTong Master Inc (Laabe Studio).
