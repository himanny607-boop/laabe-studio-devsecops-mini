# eBPFRuntime Mini (`Product45`) v1.0.0 — Free MIT Edition

**Single-File, Zero-Dependency Offline Tetragon, Falco & Seccomp Runtime Security Scanner**

- **License**: MIT Open Source (`$0+` Pay What You Want)
- **Vendor**: QuanTong Master Inc (Brand: Laabe Studio) — https://laabe-studio.pages.dev/
- **Runtime**: Pure Python 3.11+ Standard Library (**0 third-party dependencies**, single-file `ebpf_runtime_mini.py`)
- **Rules**: 8 Core Runtime Security Rules (`EBPM001`–`EBPM008`)
- **Verification**: 48 offline unit tests (100% PASS)

## Core Rules Included (`EBPM001`–`EBPM008`)

- `EBPM001` (HIGH): Unscoped Cilium Tetragon `TracingPolicy` kprobe/lsm hook
- `EBPM002` (CRITICAL): Reckless Tetragon `Sigkill`/`Override` or LSM `argError: 0` MAC bypass
- `EBPM003` (CRITICAL): Critical Falco runtime detection rule disabled (`enabled: false`)
- `EBPM004` (CRITICAL): Overly permissive/tautological Falco condition (`always`, `or true`)
- `EBPM005` (HIGH): Broad Falco trusted list/macro containing `*`, `sh`, `bash`, `curl`, `wget`, `nc`
- `EBPM006` (CRITICAL): Seccomp profile `defaultAction: SCMP_ACT_ALLOW`
- `EBPM007` (CRITICAL): Seccomp profile allows kernel-exploit/container-escape syscalls (`bpf`, `init_module`, `unshare`, `mount`, `ptrace`)
- `EBPM008` (CRITICAL): Kubernetes workload `seccompProfile: Unconfined`/missing or `privileged: true`

## Quick Start

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B ebpf_runtime_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B ebpf_runtime_mini.py sample_vulnerable_tetragon.yaml sample_vulnerable_falco.yaml sample_vulnerable_seccomp.json
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_ebpf_runtime_mini.py -v
```

## Upgrade Path

- **eBPFRuntimeGuard Pro (`LS-88`, `$89`)**: Full **28 rules (`EBP001`–`EBP028`)**, AppArmor profile auditing, `--policy` overrides, Executive HTML & native **SARIF 2.1.0**, 96 unit tests.
- **700-SKU Enterprise 100-Seat DevSecOps Ultimate Suite (`LS-87`, `$599`)**: **100 perpetual enterprise seats (`$5.99/seat`)** across the entire Laabe Studio DevSecOps catalog at https://laabe-studio.pages.dev/
