# ContainerImageSBOM Mini (`Product47`, `$0+` MIT)

> **Free Single-File Zero-Dependency Python 3 Dockerfile Security Scanner**  
> Built by **Laabe Studio (QuanTong Master Inc)** · `https://laabe-studio.pages.dev/`

## Features

- **Single Python 3 File (`container_sbom_mini.py`)** — zero `pip` dependencies, zero Docker daemon required, works 100% offline.
- **8 Core Container Hardening Rules (`CIGM001`–`CIGM008`)**:
  1. `CIGM001` (CRITICAL): Root runtime execution (`USER root` / `USER 0` / missing non-root `USER`)
  2. `CIGM002` (HIGH): Unpinned base image tag (`:latest` or missing `@sha256:` digest)
  3. `CIGM003` (CRITICAL): Hardcoded secret in `ENV` or `ARG`
  4. `CIGM004` (HIGH): Unverified `curl | sh` / `wget | bash` remote script execution
  5. `CIGM005` (HIGH): Untrusted `ADD` with remote URL or auto-extracting archive
  6. `CIGM006` (CRITICAL): Dangerous `chmod 777` or SUID/SGID (`+s`) escalation
  7. `CIGM007` (HIGH): Sensitive `.env`, `.git`, `.ssh`, `*.pem`, `*.key` copied into image
  8. `CIGM008` (MEDIUM): Missing `HEALTHCHECK` or non-distroless bloated final OS image
- **Outputs**: `text`, `json`, `markdown` + `--fail-on` CI exit code 2.

## Quick Start

```bash
python3 container_sbom_mini.py --list-rules
python3 container_sbom_mini.py sample_vulnerable_Dockerfile --fail-on HIGH
python3 container_sbom_mini.py sample_hardened_Dockerfile --format json
python3 -m unittest test_container_sbom_mini.py -v
```

## Ready for Full OCI + CycloneDX/SPDX SBOM CVE Gating?

| Feature | ContainerImageSBOM Mini (`$0+` MIT) | ContainerImageSBOMGuard Pro (`LS-94`, `$89`) | 700-SKU 100-Seat Ultimate Suite (`LS-87`, `$599`) |
| :--- | :---: | :---: | :---: |
| Dockerfile / Containerfile Rules | 8 Core Rules (`CIGM001`–`CIGM008`) | **28 Full Rules (`CIG001`–`CIG028`)** | **700-SKU Full-Stack DevSecOps Matrix** |
| OCI Manifest, Cosign & History Audit | — | ✅ | ✅ |
| CycloneDX 1.5 & SPDX 2.3 SBOM CVE Gate | — | ✅ | ✅ |
| Custom `--policy` + **SARIF 2.1.0** + Executive HTML | Text / JSON / MD | ✅ | ✅ |
| Seats & License | MIT Open Source | 1 Solo Pro Commercial Seat | **100 Perpetual Enterprise Seats (`$5.99/seat`)** |

Visit **https://laabe-studio.pages.dev/** to upgrade!
