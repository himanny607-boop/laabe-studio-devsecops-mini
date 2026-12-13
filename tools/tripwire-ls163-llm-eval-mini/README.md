# LLMEvalGuard Mini (MIT Open-Source Companion for `LS-163` `$19`)

Zero-dependency Python 3.11+ offline validator checking **8 core rules (`LEVM001`–`LEVM008`)** for LLM evaluation pipelines & hallucination CI gates — plus unbiased `Pass@k` and lexical semantic drift helpers.

> Need the full **22-Rule CI Auditor (`LEV001`–`LEV022`), Golden Dataset Runner, Semantic + Numeric Drift Detector, RAG Citation Grounding Verifier, Paired McNemar Regression Engine, SARIF 2.1.0 / JUnit XML / Offline HTML & QuickStart PDF**?
> Upgrade to **`LS-163` (`$19` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B llm_eval_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
