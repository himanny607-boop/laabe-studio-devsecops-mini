# US Sales Tax Nexus & EU VAT OSS Mini (`LS-222` MIT Companion)

8-rule (`TAXNM001`–`TAXNM008`) zero-dependency Python 3.11+ offline validator for US Economic Nexus thresholds, EU 27 VAT OSS rates, B2B Reverse Charge, and integer-cent filing checks.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B us_tax_eu_vat_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B us_tax_eu_vat_mini.py --check-nexus CA 550000 200
PYTHONDONTWRITEBYTECODE=1 python3 -B us_tax_eu_vat_mini.py --calc-vat FI 10000
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_us_tax_eu_vat_mini.py
```

Need **28 rules (`TAXN001`–`TAXN028`)**, complete 50-state + DC & EU-27 ruleset, CSV/SARIF/HTML reports & Py/TS Starters? Upgrade to **`LS-222` (`$29`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
