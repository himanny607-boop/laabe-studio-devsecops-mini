# Zero-Trust Service Mesh mTLS & SPIFFE/SPIRE Mini (`LS-216` MIT Companion)

8-rule (`MSHM001`–`MSHM008`) zero-dependency Python 3.11+ offline validator for STRICT Service Mesh mTLS, SPIFFE SVID TTLs, KMS/HSM Root CA backing, dual-CA overlap, XFCC sanitization, and `--check-spiffe`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B mesh_mtls_spiffe_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B mesh_mtls_spiffe_mini.py --check-spiffe "spiffe://prod.example/ns/api/sa/web" 4
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_mesh_mtls_spiffe_mini.py
```

Need **26 rules (`MTLS001`–`MTLS026`)**, SARIF 2.1.0, `--simulate-rotation`, Python + TypeScript Starters & Offline Workbench? Upgrade to **`LS-216` (`$29`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
