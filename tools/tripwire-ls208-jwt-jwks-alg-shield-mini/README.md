# JWT & JWKS KeyRotation & AlgorithmConfusion Mini (MIT · `LS-208` Companion)

Zero-dependency 8-rule JWT algorithm confusion, `jku`/`jwk` header injection, clock skew & JWKS rotation overlap audit CLI.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B jwt_jwks_alg_shield_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B jwt_jwks_alg_shield_mini.py --check-alg ES256 ES256,EdDSA
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_jwt_jwks_alg_shield_mini.py
```

Need all **24 rules (`JWKS001`–`JWKS024`)**, `--simulate-token`, `--verify-jwks`, SARIF 2.1.0, Py+TS Starters & Offline Workbench HTML? Upgrade to **`LS-208` (`$24`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
