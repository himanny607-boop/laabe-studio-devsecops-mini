# US LLC & S-Corp Bookkeeping Mini (`LS-225` MIT Companion)

8-rule (`BKTXM001`–`BKTXM008`) zero-dependency Python 3.11+ offline validator for US LLC/S-Corp bookkeeping separation, Schedule C / 1120-S expense categorization, and 2027 Form 1040-ES quarterly tax estimation.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B llc_scorp_bookkeeping_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B llc_scorp_bookkeeping_mini.py --categorize "AWS RDS" -42000
PYTHONDONTWRITEBYTECODE=1 python3 -B llc_scorp_bookkeeping_mini.py --calc-quarterly-tax 18000000 SCORP
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_llc_scorp_bookkeeping_mini.py
```

Need **28 rules (`BKTX001`–`BKTX028`)**, 24-category IRS Schedule C/1120-S ledger categorizer, Stripe/QuickBooks/Xero invoice reconciliation, SARIF/HTML/CSV reports & Py/TS Starters? Upgrade to **`LS-225` (`$29`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
