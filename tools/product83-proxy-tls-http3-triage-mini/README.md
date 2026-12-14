# ProxyTlsHttp3Triage Mini (MIT Open-Source Companion for `Product83`)

Zero-dependency Python 3.11+ offline validator (8 core rules `PXTM001`–`PXTM008` + `--triage-5xx` Envoy/HAProxy/Nginx 502/503/504 decoder).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B proxy_tls_http3_triage_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B proxy_tls_http3_triage_mini.py --triage-5xx 503 --flag UH
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full 100-recipe MD/JSON/CSV playbook + 20-rule CLI + Dark-Gold Offline HTML Explorer?** Upgrade to **`Product83` (`$9`)** at https://whop.com/laabe-studio/ (use **`NEWYEAR2027`** for **20% OFF**).
