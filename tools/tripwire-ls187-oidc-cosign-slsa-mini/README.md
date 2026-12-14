# OIDCCosignSLSA Mini (MIT Open-Source Companion for `LS-187`)

Zero-dependency Python 3.11+ offline validator (8 core rules `SLSM001`–`SLSM008` + 40-char commit SHA-pin verifier).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B oidc_cosign_slsa_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full commercial pack?** Upgrade to **`LS-187` (`$24`)** — 24-Rule Py+TS GitHub Actions OIDC, Sigstore Cosign & SLSA Level-3 Attestation Kit (Provenance Verifier + Offline Workbench) at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
