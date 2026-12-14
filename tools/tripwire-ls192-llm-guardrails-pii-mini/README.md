# LLMGuardrailsPII Mini (MIT Open-Source Companion for `LS-192`)

Zero-dependency Python 3.11+ offline validator (8 core rules `LGFM001`–`LGFM008` + `--redact-pii`).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B llm_guardrails_pii_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full commercial pack?** Upgrade to **`LS-192` (`$29`)** — 26-Rule Py+TS LLM Guardrails, PII Redaction, Jailbreak & Prompt-Leak Firewall Kit at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
