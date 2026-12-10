# CiliumEBPF Mini (`Product57` — Free `$0+` MIT Lead Magnet)

**Single-File, Zero-Dependency Pure Python 3 Offline Scanner for Cilium eBPF Network Policies, Falco Rules & Tetragon `TracingPolicy` (`EBPM001`–`EBPM008`).**

- **License**: MIT Open Source (`$0+` PWYW)
- **Dependencies**: `0` (Python 3.11+ stdlib only, 100% offline)
- **Rules**: 8 Core Rules (`EBPM001`–`EBPM008`) + Built-In Egress Blast Radius Preview

## Quick Start

```bash
# List all 8 core rules
python3 -B cilium_ebpf_mini.py --list-rules

# Scan vulnerable sample manifests
python3 -B cilium_ebpf_mini.py sample_vulnerable_cilium.yaml sample_vulnerable_falco_tetragon.yaml

# Scan hardened sample manifests (100/100 PASS)
python3 -B cilium_ebpf_mini.py sample_hardened_cilium.yaml sample_hardened_falco_tetragon.yaml

# Export JSON or Markdown
python3 -B cilium_ebpf_mini.py sample_vulnerable_cilium.yaml --format json --fail-on NONE
python3 -B cilium_ebpf_mini.py sample_vulnerable_cilium.yaml --format markdown --fail-on NONE

# Run automated unit tests (62 tests)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_cilium_ebpf_mini.py -v
```

## Upgrade Paths (Pro & Enterprise)

| Feature | CiliumEBPF Mini (`$0+` MIT) | `LS-125` 125th Edition Dark-Gold Flagship (`$129`) | `LS-115` 900th Empire 300-Seat Suite (`$799`) |
| :--- | :---: | :---: | :---: |
| Pure Python 3 Offline Zero-Dep | ✅ | ✅ | ✅ |
| Rules Coverage | 8 Core (`EBPM001`–`EBPM008`) | **32 Full (`EBP001`–`EBP032`)** | **36 Cross-Domain Enterprise Rules** |
| Network Graph & Conflict Analyzer | Blast Radius Preview | **`ebpf_graph.py` & `--net-graph` Pod-to-Pod + Allow/Deny Conflict Analyzer** | **5-Framework Compliance Matrix + 300-Seat Rollout** |
| Executive Reports & CI | Text / JSON / Markdown | **Luxury Dark-Gold HTML + `--policy` + SARIF 2.1.0** | **Dark-Gold Board HTML + HMAC Ledger + SARIF 2.1.0** |

Explore both upgrades at **https://laabe-studio.pages.dev/**
