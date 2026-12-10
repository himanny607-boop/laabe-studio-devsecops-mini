# VaultHCL Mini (`Product56` — `$0+` Free MIT Lead Magnet)

> **Single-File Pure Python 3.11+ | Zero Dependencies | 100% Offline | MIT License**  
> Scan **HashiCorp Vault `config.hcl`**, **ACL Policy `.hcl`**, **PKI Role JSON/YAML**, and **Kubernetes Vault Agent Injector** configs across **8 high-impact security rules (`VLTM001`–`VLTM008`)** with instant **Blast Radius Preview**.

## Quick Start

```bash
# List all 8 VLTM001-VLTM008 rules
PYTHONDONTWRITEBYTECODE=1 python3 -B vault_hcl_mini.py --list-rules

# Scan vulnerable Vault HCL + PKI/K8s samples
PYTHONDONTWRITEBYTECODE=1 python3 -B vault_hcl_mini.py sample_vulnerable_vault.hcl sample_vulnerable_pki_k8s.yml

# Scan hardened samples (100/100 A+ PASS)
PYTHONDONTWRITEBYTECODE=1 python3 -B vault_hcl_mini.py sample_hardened_vault.hcl sample_hardened_pki_k8s.yml

# Output JSON or Markdown
PYTHONDONTWRITEBYTECODE=1 python3 -B vault_hcl_mini.py sample_vulnerable_vault.hcl --format json --fail-on NONE

# Run 62+ offline unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_vault_hcl_mini.py -v
```

## Upgrade to Full Production Coverage

| Capability | VaultHCL Mini (`$0+` MIT) | `LS-122` Vault & PKI Guard Pro (`$129` Dark-Gold Flagship) | `LS-115` 900th Empire 300-Seat Master Suite (`$799`) |
| :--- | :---: | :---: | :---: |
| Rules | 8 Core Rules (`VLTM001`–`VLTM008`) | **32 Full Rules (`VLT001`–`VLT032`)** | **36 Cross-Domain Rules Across 6 DevSecOps Domains** |
| Policy Risk Graph | Blast Radius Preview | **Full `policy_graph.py` & `--policy-graph` Escalation Topology** | **5-Framework `--compliance-matrix` + 300-Seat `--org-rollout`** |
| Reports & CI/CD | Text / JSON / Markdown | **Dark-Gold Executive HTML + `--policy` + SARIF 2.1.0** | **Dark-Gold Board HTML + HMAC Ledger + SARIF 2.1.0** |
| License | MIT Open Source | 1-Seat Perpetual Flagship | **300 Perpetual Enterprise Seats (`$2.66/seat`)** |

Visit **Laabe Studio (QuanTong Master Inc)**: https://laabe-studio.pages.dev/
