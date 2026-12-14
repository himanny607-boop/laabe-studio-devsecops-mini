# Python & Node.js Memory Leak, Event-Loop & Async Prod Triage Mini (`Product89` MIT Companion)

8-rule (`RTDM001`–`RTDM008`) zero-dependency Python 3.11+ offline validator for V8 heap limits, Node.js event-loop p99 lag, `MALLOC_ARENA_MAX`, asyncio sync-block detection, `CLOSE_WAIT` FD leaks, pooled clients, and `--triage-incident`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B py_node_memleak_async_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B py_node_memleak_async_mini.py --triage-incident oomkill-137
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_py_node_memleak_async_mini.py
```

Need **100 production recipes (`MEMA001`–`MEMA100` in MD/JSON/CSV 100% parity)** + **20-rule SARIF CLI** + **Dark-Gold Zero-CDN HTML Explorer**? Upgrade to **`Product89` (`$9`)** at https://whop.com/laabe-studio/ (use **`NEWYEAR2027`** for 20% OFF).
