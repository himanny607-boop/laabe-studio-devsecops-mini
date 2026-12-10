# SOC2Evidence Mini (Product40 — 40th Gumroad Milestone Free Release)

**Free Single-File, Zero-Dependency Offline SOC 2 Evidence Chain & Repository Compliance Scanner (MIT License)**

Catch the 8 highest-impact SOC 2 Type II audit blockers in seconds — zero SaaS tokens, zero pip dependencies, 100% pure Python 3.11+ stdlib.

## What's Included (MIT Open Source)

- `soc2_mini.py`: Single-file offline scanner checking **8 core SOC 2 rules (`SOCM001`–`SOCM008`)**:
  - `SOCM001` (`CC6.2`): Quarterly user access review freshness (`<=90d`) & approval
  - `SOCM002` (`CC6.1`): 100% MFA & SSO coverage
  - `SOCM003` (`CC8.1`): Main branch protection, no force-push, peer review & zero self-merged PRs
  - `SOCM004` (`CC6.6`/`CC6.7`): Encryption at rest & TLS >= 1.2
  - `SOCM005` (`CC7.2`): Audit log retention >= 365 days & immutable storage
  - `SOCM006` (`A1.2`): Encrypted backups & DR restore drill freshness (`<=180d`)
  - `SOCM007` (`CC7.4`/`CC9.2`): `SECURITY.md` (with `--repo` check), Incident Response Plan, and annual vendor risk review
  - `SOCM008` (`CC7.1`): Open `error`/CRITICAL/HIGH security findings in SARIF 2.1.0 scan reports (`--sarif`)
- `sample_vulnerable_soc2.json`, `sample_hardened_soc2.json`, `sample_scan.sarif.json`
- `test_soc2_mini.py`: **40 Offline Unit Tests (100% PASS)**

## Quick Start

```bash
python3 soc2_mini.py sample_vulnerable_soc2.json --sarif sample_scan.sarif.json
python3 soc2_mini.py sample_hardened_soc2.json --format markdown
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_soc2_mini.py -v
```

## Upgrade Path

- **SOC2EvidenceGuard Pro (`LS-75`, `$99` one-time)** — 75th Milestone Flagship CLI: **28 full SOC 2 Type II + ISO 27001:2022 + NIST 800-53 Rev 5 controls (`SOC001`–`SOC028`)**, multi-tool **SARIF 2.1.0 deduplication & SLA gates**, and one-command **PBC Auditor Packages (JSON + Markdown + self-contained HTML)**.
- **Complete 600-SKU Enterprise Master Vault (`LS-72`, 50 Seats, `$499` one-time)**: 50 perpetual commercial seats unlocking the entire Laabe Studio DevSecOps catalog at https://laabe-studio.pages.dev/
