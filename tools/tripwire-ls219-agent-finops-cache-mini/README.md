# AI Coding Agent Token Cost Governor & Prompt-Cache Mini (`LS-219` MIT Companion)

8-rule (`AFNM001`–`AFNM008`) zero-dependency Python 3.11+ offline validator for Claude Code / Codex / Cursor session token caps, daily USD limits, prompt-cache hit ratio >= 60%, tool-call loop breakers, model-tier routing, and `--check-session`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B agent_finops_cache_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B agent_finops_cache_mini.py --check-session 120000 92000 14000 2.50 14
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_agent_finops_cache_mini.py
```

Need **26 rules (`AGFIN001`–`AGFIN026`)**, SARIF 2.1.0, `--simulate-cache`, Python + TypeScript Starters & Offline HTML Workbench? Upgrade to **`LS-219` (`$29`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
