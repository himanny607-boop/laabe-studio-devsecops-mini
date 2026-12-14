# tripwire-ls251-llm-guardrail-proxy-mini (`LS-251` MIT Mini)

8-rule pre-LLM PII redaction, >=0.85 grounding score, prompt-injection guard, strict JSON Schema & ZDR DPA validator (`LLMGM001`–`LLMGM008`) + `--analyze-guardrail`.

```bash
python3 -B llm_guardrail_proxy_mini.py --list-rules
python3 -B -m unittest discover -s . -p 'test_*.py'
```
