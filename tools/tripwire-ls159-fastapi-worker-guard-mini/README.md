# FastAPIWorkerGuard Mini (MIT Open-Source Companion for `LS-159` `$24`)

Zero-dependency Python 3.11+ offline AST validator checking **8 core rules (`FAWM001`–`FAWM008`)** for FastAPI & AsyncIO workers: blocking `time.sleep()` / `requests.*` inside `async def`, unbounded `asyncio.Queue()`, fire-and-forget `asyncio.create_task()`, unbounded `lru_cache(maxsize=None)`, wildcard CORS with credentials, `subprocess(..., shell=True)`, and unsafe `pickle.loads` — plus an async worker RPS/RAM capacity estimator.

> Need the full **Zero-Dep BoundedTokenBucketLimiter, IdempotentAsyncQueue (TTL + Backoff + DLQ), MemoryWatchdog (503 Load-Shedding), Hardened FastAPI Lifespan Blueprint + 22-Rule `fastapi_worker_guard_cli.py` (`FAW001`–`FAW022`) & QuickStart PDF**?
> Upgrade to **`LS-159` (`$24` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B fastapi_worker_guard_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
