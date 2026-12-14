# EU AI Act, NIST AI RMF & ISO 42001 Mini (`LS-226` MIT Companion)

8-rule (`AICMM001`–`AICMM008`) zero-dependency Python 3.11+ offline validator for EU AI Act risk tiering, GPAI systemic risk thresholds (`>= 1e25 FLOPs`), and SHA-256 model lineage verification.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B ai_compliance_audit_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B ai_compliance_audit_mini.py --classify-risk employment_hr_screening 1e22
PYTHONDONTWRITEBYTECODE=1 python3 -B ai_compliance_audit_mini.py --check-lineage 0000000000000000000000000000000000000000000000000000000000000001
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_ai_compliance_audit_mini.py
```

Need **28 tri-framework rules (`AICM001`–`AICM028`)**, Annex IV Model Card lineage auditing, SHA-256 hash-chained Red-Team Evidence exports, SARIF/HTML/CSV reports & Py/TS Release Gates? Upgrade to **`LS-226` (`$29`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
