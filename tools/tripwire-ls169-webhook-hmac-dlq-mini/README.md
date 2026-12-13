# WebhookHMACDLQ Mini (MIT Open-Source Companion for `LS-169` `$19`)

Zero-dependency Python 3.11+ offline validator checking **8 core Webhook HMAC, Replay & DLQ rules (`WHKM001`–`WHKM008`)** plus a constant-time HMAC-SHA256 replay-window verifier.

> Need the full **22-Rule Python + TypeScript Static Auditor CLI (`WHK001`–`WHK022` with SARIF 2.1.0 & Offline HTML), Drop-In Py/TS Dual-Secret Verifiers, SQLite Idempotency Store, Circuit-Breaker DLQ Replay Worker & QuickStart PDF**?
> Upgrade to **`LS-169` (`$19` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B webhook_hmac_dlq_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
