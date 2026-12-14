# 220th Edition — SOC2 Type II + GDPR + HIPAA Compliance Mini (`LS-220` MIT Companion)

8-rule (`CMPM001`–`CMPM008`) zero-dependency Python 3.11+ offline validator for SOC2 MFA/WORM logs, GDPR 30d DSAR / EU residency / 72h breach workflow, HIPAA BAA / TLS 1.3 / SHA-256 evidence chaining, and `--verify-chain`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B soc2_gdpr_hipaa_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B soc2_gdpr_hipaa_mini.py --verify-chain CC6.1 okta_mfa.json
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_soc2_gdpr_hipaa_mini.py
```

Need **28 rules (`COMP001`–`COMP028`)**, SARIF 2.1.0, `--collect-evidence`, Python + TypeScript Compliance Firewalls & Offline HTML Workbench? Upgrade to **`LS-220` 🏆 220th Edition (`$29`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
