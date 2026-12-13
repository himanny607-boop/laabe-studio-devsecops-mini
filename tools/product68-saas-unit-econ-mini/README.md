# SaaSUnitEcon Mini (MIT Open-Source Companion for `Product68` `$9`)

Zero-dependency Python 3.11+ offline SaaS Pricing, Churn & NRR unit-economics calculator and **8-rule guardrail auditor (`UEM001`–`UEM008`)** checking LTV:CAC, CAC payback months, monthly gross churn, annual GRR, annual NRR, SaaS/AI gross margin, Quick Ratio, and Rule of 40.

> Need the full **100-Metric SaaS Pricing, Churn & NRR Playbook (MD/JSON/CSV 100% Parity) + Offline Zero-CDN Interactive Unit Economics Simulator HTML + 10-Rule CLI & QuickStart PDF**?
> Upgrade to **`Product68` (`$9` one-time buyout)** at https://whop.com/laabe-studio/ or https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF Pro kits)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B saas_unit_econ_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B saas_unit_econ_mini.py --mrr 20000 --arpa 120 --churn 1.5 --expansion 2.5 --json
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
