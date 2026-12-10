# ServiceMeshMTLS Mini (`Product46` — Free MIT Edition)

> **Free Single-File Zero-Dependency Istio, Linkerd & Cilium East-West mTLS & AuthZ Scanner (MIT)**  
> **Vendor**: QuanTong Master Inc (Brand: Laabe Studio) | https://laabe-studio.pages.dev/

## What's Included (100% Free & Open Source under MIT)

- **`servicemesh_mtls_mini.py`**: Single-file pure Python 3.11+ CLI with zero pip dependencies and a built-in multi-document YAML/JSON parser.
- **8 Core Rules (`SMTM001`–`SMTM008`)**:
  - `SMTM001` (CRITICAL): Istio `PeerAuthentication` disables mTLS (`DISABLE` / `portLevelMtls`)
  - `SMTM002` (HIGH): Istio `PeerAuthentication` downgrades to `PERMISSIVE`
  - `SMTM003` (CRITICAL): Istio `DestinationRule` disables TLS or enables `insecureSkipVerify: true`
  - `SMTM004` (CRITICAL): Istio `AuthorizationPolicy` permits unauthenticated or wildcard `ALLOW`
  - `SMTM005` (HIGH): Istio `AuthorizationPolicy` allows wildcard HTTP methods/paths
  - `SMTM006` (CRITICAL): Linkerd `Server`/`ServerAuthorization`/`MeshTLSAuthentication` permits unauthenticated or wildcard access
  - `SMTM007` (CRITICAL): `CiliumNetworkPolicy` exposes unrestricted `world`/`all` ingress or egress
  - `SMTM008` (HIGH): `CiliumNetworkPolicy` allows broad `0.0.0.0/0` or `::/0` CIDR
- **6 Vulnerable & Hardened YAML Samples** (Istio, Linkerd, Cilium) + **52 Automated Unit Tests (100% PASS)**.

## Quick Start

```bash
python3 servicemesh_mtls_mini.py --list-rules
python3 servicemesh_mtls_mini.py sample_vulnerable_istio.yaml --fail-on HIGH
python3 servicemesh_mtls_mini.py sample_hardened_istio.yaml --format json
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Ready for Production Enterprise Mesh Governance?

| Feature | ServiceMeshMTLS Mini (`$0+` MIT) | **ServiceMeshMTLSGuard Pro (`LS-91`, `$89`)** | **700-SKU 100-Seat Ultimate Suite (`LS-87`, `$599`)** |
| :--- | :---: | :---: | :---: |
| Istio / Linkerd / Cilium Rules | 8 Core (`SMTM001`–`SMTM008`) | **28 Full Rules (`SMT001`–`SMT028`)** | **700-SKU Full DevSecOps Matrix** |
| Gateway, JWT, Sidecar, EnvoyFilter, SPIRE | ❌ | ✅ | ✅ |
| Custom `--policy` Overrides | ❌ | ✅ | ✅ |
| **SARIF 2.1.0** + Executive HTML Reports | Text / JSON / MD | ✅ | ✅ |
| Commercial Seats | MIT Open Source | 1 Solo Pro Seat | **100 Enterprise Seats (`$5.99/seat`)** |

Upgrade anytime at https://laabe-studio.pages.dev/
