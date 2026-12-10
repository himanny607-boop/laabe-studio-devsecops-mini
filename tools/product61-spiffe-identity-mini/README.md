# SPIFFEIdentity Mini (`Product61`) — Free Zero-Dependency SPIFFE/SPIRE Workload Identity Scanner

> **MIT Open Source | Single-File Pure Python 3.11+ | Zero Dependencies | 8 Core Zero-Trust Rules (`SPFM001`–`SPFM008`)**

Scan SPIRE `server.conf` / `agent.conf`, Registration Entries JSON, and Kubernetes SPIFFE manifests 100% offline in milliseconds.

## Core Rules Included (`SPFM001`–`SPFM008`)

- `SPFM001`: Excessive SVID TTL (`>4h` X.509 / `>1h` JWT)
- `SPFM002`: Overly broad / wildcard selectors (`k8s:ns:*`, `unix:uid:*`)
- `SPFM003`: `insecure_bootstrap = true` MITM risk
- `SPFM004`: Weak CA key algorithm (`rsa-1024`, `rsa-2048`, `sha1`, `dsa`)
- `SPFM005`: Missing hardware/cloud NodeAttestor (join-token only)
- `SPFM006`: Wildcard or cleartext `http://` cross-trust-domain federation
- `SPFM007`: Direct `hostPath: /run/spire/sockets` mount instead of `csi.spiffe.io`
- `SPFM008`: `admin: true` escalation or `unix:uid:0` / `k8s:sa:default` selectors

## Quick Start

```bash
python3 spiffe_identity_mini.py --list-rules
python3 spiffe_identity_mini.py sample_vulnerable_spire.conf sample_vulnerable_entries.json
python3 spiffe_identity_mini.py sample_hardened_spire.conf sample_hardened_entries.json
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Upgrade to Full Pro & Enterprise Suites

- **Solo Flagship (`LS-137`, `$129` Dark-Gold Flagship)**: Unlock all **32 rules (`SPF001`–`SPF032`)**, built-in **SPIFFE Trust Domain & Workload Attestation Trust Graph Analyzer (`trust_graph.py` & `--trust-graph`)**, **Dark-Gold Executive HTML Report**, custom `--policy`, and native **SARIF 2.1.0**.
- **500-Seat Global Enterprise (`LS-130`, `$999` Sovereign Master Vault = `$1.998/seat`)**: 40 cross-domain rules across 8 enterprise security domains, 7-framework compliance matrix, and 500 perpetual global seats.
- Visit: https://laabe-studio.pages.dev/
