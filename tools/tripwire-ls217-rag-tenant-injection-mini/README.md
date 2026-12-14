# LLM RAG VectorDB Tenant Isolation & Prompt Injection Mini (`LS-217` MIT Companion)

8-rule (`RAGM001`–`RAGM008`) zero-dependency Python 3.11+ offline validator for pre-retrieval tenant isolation, document ACL enforcement, indirect prompt injection detection, semantic cache scoping, and `--check-chunk`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B rag_tenant_injection_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B rag_tenant_injection_mini.py --check-chunk tenant_a tenant_a "Latency SLO is 120ms"
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_rag_tenant_injection_mini.py
```

Need **24 rules (`RAG001`–`RAG024`)**, SARIF 2.1.0, `--check-acl`, `--scan-chunks`, Python + TypeScript Starters & Offline Workbench? Upgrade to **`LS-217` (`$24`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
