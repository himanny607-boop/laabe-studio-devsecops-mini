# TerraformRegistry Mini (`Product49` — Free `$0+` MIT)

> **Single-File, Zero-Dependency Pure Python 3 Terraform Module & Provider Pinning Supply-Chain Scanner**

## 8 Core Built-In Rules (`TMRM001`–`TMRM008`)
1. `TMRM001` — Registry module missing explicit `version` pin
2. `TMRM002` — Unbounded module version (`>=`, `*`, major-only `~>`)
3. `TMRM003` — Git module source not pinned to 40-char commit SHA
4. `TMRM004` — Insecure plaintext `http://` or `git://` module source URL
5. `TMRM005` — Provider missing tightly pinned version constraint
6. `TMRM006` — `.terraform.lock.hcl` missing `h1:`/`zh:` SHA checksums
7. `TMRM007` — S3 remote state backend missing `encrypt = true`
8. `TMRM008` — Hardcoded AWS keys or Terraform API tokens

## Quick Start

```bash
python3 terraform_registry_mini.py sample_hardened_registry.tf sample_hardened.terraform.lock.hcl
python3 terraform_registry_mini.py sample_vulnerable_registry.tf sample_vulnerable.terraform.lock.hcl --format markdown
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -q
```

## Upgrade Paths
- **Solo Pro (`LS-101`, `$89` One-Time)**: **TerraformModuleRegistryGuard Pro** — all **30 rules (`TMR001`–`TMR030`)**, custom `--policy` private registry allowlists, GCS/AzureRM/Consul/PG/Cloud backends, CI `-lockfile=readonly` gates, Executive HTML & **SARIF 2.1.0**.
- **Enterprise Flagship (`LS-100`, `$699` One-Time = `$3.50/seat`)**: **Laabe 100th Centennial 800-SKU Enterprise 200-Seat DevSecOps Crown Suite** — **40 cross-layer governance rules** mapped to 7 global frameworks (SOC2 Type II, ISO 27001, PCI-DSS 4.0, HIPAA, EU GDPR, NIST CSF 2.0, OWASP LLM Top 10), 200-seat HMAC-SHA256 offline ledger, SARIF 2.1.0 merger & Black-Gold Executive Board HTML reports -> https://laabe-studio.pages.dev/
