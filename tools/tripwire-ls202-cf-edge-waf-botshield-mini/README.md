# CFEdgeWAFBotShield Mini (MIT Open-Source Companion for `LS-202`)

Zero-dependency Python 3.11+ offline validator (8 core rules `CFWM001`–`CFWM008` + `--eval-req` WAF/Bot inspector).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B cf_edge_waf_botshield_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B cf_edge_waf_botshield_mini.py --eval-req "/api?q=1 UNION SELECT 1" "Mozilla/5.0"
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full 24-rule Py+TS commercial kit?** Upgrade to **`LS-202` (`$24`)** — Cloudflare Workers Edge WAF, Dynamic RateLimit & BotShield Kit at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
