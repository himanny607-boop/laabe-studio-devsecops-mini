# RedisValkeyStampedeGuard Mini (MIT Open-Source Companion for `LS-199`)

Zero-dependency Python 3.11+ offline validator (8 core rules `RVCM001`–`RVCM008` + `--simulate-stampede`).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B redis_valkey_stampede_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full commercial pack?** Upgrade to **`LS-199` (`$19`)** — 22-Rule Py+TS Redis/Valkey Cache Stampede, Circuit-Breaker & Hot-Key Guard Kit at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
