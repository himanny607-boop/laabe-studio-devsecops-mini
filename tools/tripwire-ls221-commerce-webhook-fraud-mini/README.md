# Stripe, Shopify & Etsy Webhook Reconcile, Fraud & Tax Mini (`LS-221` MIT Companion)

8-rule (`ECMM001`–`ECMM008`) zero-dependency Python 3.11+ offline validator for raw-body HMAC verification, 300s replay windows, idempotency ledgers, integer-cent payout reconciliation, chargeback fraud defense, EU VAT/US Tax checks, and `--check-reconcile`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B commerce_webhook_fraud_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B commerce_webhook_fraud_mini.py --check-reconcile 10600 10600 427
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_commerce_webhook_fraud_mini.py
```

Need **22 rules (`ECOM001`–`ECOM022`)**, SARIF 2.1.0, `--score-fraud`, Python + TypeScript Starters & Offline HTML Workbench? Upgrade to **`LS-221` (`$19`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
