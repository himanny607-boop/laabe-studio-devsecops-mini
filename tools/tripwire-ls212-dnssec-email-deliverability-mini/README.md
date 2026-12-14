# DNSSEC, SPF/DKIM/DMARC/BIMI Email Deliverability Mini (MIT · `LS-212` Companion)

Zero-dependency 8-rule DNSSEC, RFC 7208 SPF 10-lookup cap, DKIM 2048-bit, DMARC, BIMI & MTA-STS audit CLI.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B dnssec_email_deliverability_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B dnssec_email_deliverability_mini.py --check-spf 'v=spf1 include:_spf.a.invalid -all'
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_dnssec_email_deliverability_mini.py
```

Need all **22 rules (`EMDA001`–`EMDA022`)**, `--evaluate-auth`, `--verify-spf-lookups`, SARIF 2.1.0, Py+TS Starters & Offline Workbench HTML? Upgrade to **`LS-212` (`$19`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
