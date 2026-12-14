# GhaOidcSlsa Mini (MIT Open-Source Companion for `LS-198`)

Zero-dependency Python 3.11+ offline validator (8 core rules `GHAM001`–`GHAM008` + `--check-pin`).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B gha_oidc_slsa_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full commercial pack?** Upgrade to **`LS-198` (`$24`)** — 24-Rule Py+TS GitHub Actions OIDC, Supply-Chain & SLSA Provenance Hardening Kit at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
