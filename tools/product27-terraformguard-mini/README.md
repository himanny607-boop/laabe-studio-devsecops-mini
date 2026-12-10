# TerraformGuard Mini — Free Zero-Dependency Terraform Security Fast Scanner

**Product 27** | **Price:** `$0+` (Free Forever, MIT License) | **Runtime:** Python 3.11+ Standard Library Only (`0` Pip Dependencies)
**Vendor:** QuanTong Master Inc (Brand: Laabe Studio) | **Catalog:** https://laabe-studio.pages.dev/

---

## What It Does

`terraformguard_mini.py` is a single-file, zero-dependency Python CLI that inspects Terraform `.tf` files completely offline (no `terraform`, Go binaries, or cloud credentials required) and catches 8 high-impact cloud misconfigurations before `terraform apply`:

- `TGM001` — Public `0.0.0.0/0` or `::/0` ingress on high-risk ports (SSH, RDP, MySQL, PostgreSQL, Redis, MongoDB, or all ports)
- `TGM002` — Public AWS S3 ACL (`public-read` / `public-read-write`) or public GCP GCS `allUsers` IAM binding
- `TGM003` — Unencrypted AWS EBS volumes or RDS storage (`encrypted = false` / `storage_encrypted = false`)
- `TGM004` — Publicly accessible RDS databases (`publicly_accessible = true`)
- `TGM005` — Overly permissive IAM policies granting wildcard `Action = "*"` with `Effect = "Allow"`
- `TGM006` — EC2 instances missing IMDSv2 enforcement (`http_tokens = "required"`)
- `TGM007` — Hardcoded credential literals or cloud access key prefixes (`AKIA...`, `ghp_...`)
- `TGM008` — Missing `terraform.required_version` or missing resource governance `tags`

Outputs **Text**, **JSON**, or **Markdown** reports plus `--strict` CI exit codes.

## Quick Start

```bash
# 1. Run against the bundled sample Terraform manifest
python3 terraformguard_mini.py sample_infra.tf

# 2. Enforce strict CI gate and export Markdown
python3 terraformguard_mini.py ./infra --format markdown --strict --out TF_REPORT.md

# 3. Export JSON for automation pipelines
python3 terraformguard_mini.py sample_infra.tf --format json
```

## Run the Automated Tests (28 Unit Tests)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_terraformguard_mini.py -v
```

## Upgrade to Pro & Enterprise (One-Time Perpetual Licenses — Zero Recurring Fees)

When your cloud & platform team needs full multi-cloud HCL2 parsing, configuration drift detection, GitHub Code Scanning SARIF 2.1.0, or HTTP/CSP header hardening:

1. **TerraformGuard Pro (`LS-41`, `$89` One-Time)**: Full **24-rule** AWS, GCP & Azure HCL2 security auditor (`TG001`–`TG024`), pure-Python HCL2 parser (`resource`/`data`/`variable`/`module`/`locals`/`jsonencode`/heredocs), **offline HCL-to-HCL & HCL-vs-`tfstate` drift detector**, custom JSON policy files, **SARIF 2.1.0** for GitHub Code Scanning, and **56 automated unit tests**.
2. **HeaderShield Pro (`LS-42`, `$99` One-Time)**: Zero-dependency offline HTTP response header & CSP auditor (**20 OWASP rules** across raw HTTP, Nginx, Cloudflare Pages `_headers`, and JSON captures), **SARIF 2.1.0 / Markdown / JSON** reports, plus built-in **Nginx / Cloudflare / Caddy / Express** hardened config generator (**56 automated unit tests**).
3. **Laabe Complete 300-SKU Enterprise Vault (`LS-34`, `$299` One-Time, 25-Seat Corporate License)**: Unlock TerraformGuard Pro, HeaderShield Pro, and our complete 300-SKU engineering suite for up to **25 engineers** under one perpetual corporate license at **https://laabe-studio.pages.dev/**.
