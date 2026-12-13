# StripeDunning Mini (MIT Open-Source Companion for `LS-161` `$19`)

Zero-dependency Python 3.11+ offline validator checking **8 core rules (`SDNM001`–`SDNM008`)** for Stripe subscription webhooks & dunning pipelines — plus an involuntary churn MRR rescue calculator.

> Need the full **Zero-Dep HMAC-SHA256 Webhook Verifier, SQLite `event.id` Idempotency + DLQ Ledger, Soft/Hard Decline Dunning State Machine, 9 Recovery Email Templates, 22-Rule SARIF/HTML CLI (`SDN001`–`SDN022`) & QuickStart PDF**?
> Upgrade to **`LS-161` (`$19` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B stripe_dunning_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
