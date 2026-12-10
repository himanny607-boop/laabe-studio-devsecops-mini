# LocalDoc Vault Mini — 5-Language Quickstart & Docker/Ollama Fixer Cheatsheet

> **Free $0+ Edition by Laabe Studio** · Zero Cloud API Fees · Zero Dependencies  
> **Upgrade to Full LocalDoc Vault Pro ($69) with Launch Offer**: [https://laabe-studio.pages.dev/products/localdoc-vault?ref=gr-mini&coupon=LAUNCH20](https://laabe-studio.pages.dev/products/localdoc-vault?ref=gr-mini&coupon=LAUNCH20)

---

## 1. 60-Second Terminal Commands (Copy & Paste)

```bash
# 1) Check Python, Ollama port 11434, and Docker host bridge
PYTHONDONTWRITEBYTECODE=1 python3 -B LocalDoc_Mini_Diagnostic.py --doctor

# 2) Test zero-dependency offline BM25 search on the sample fixture
PYTHONDONTWRITEBYTECODE=1 python3 -B LocalDoc_Mini_Diagnostic.py search ./sample_mini_doc.md "host.docker.internal 11434"

# 3) Export 3 verified Ollama Strict JSON prompt blueprints
PYTHONDONTWRITEBYTECODE=1 python3 -B LocalDoc_Mini_Diagnostic.py --prompts
```

---

## 2. Docker-to-Ollama Host Bridge 3-Step Fixer

1. **Linux / macOS / WSL2 `docker-compose.yml`**:
   ```yaml
   extra_hosts:
     - "host.docker.internal:host-gateway"
   environment:
     - OLLAMA_HOST=http://host.docker.internal:11434
   ```
2. **Test from inside container**: `PYTHONDONTWRITEBYTECODE=1 python3 -B LocalDoc_Mini_Diagnostic.py --doctor --json`
3. **Zero-GPU Fallback**: Even when Ollama is stopped, `LocalDoc_Mini_Diagnostic.py search` runs 100% offline.

---

## 3. Hardware RAM -> Local Model Selection Table

| RAM | Recommended Model | Quantization | Ideal Task |
| :--- | :--- | :---: | :--- |
| **8GB** | `llama3.2:3b` | `Q4_K_M` | Invoice totals & short action items |
| **16GB** | `qwen2.5:7b` | `Q4_K_M` | Multilingual strict JSON & local RAG |
| **32GB+** | `qwen2.5:14b` | `Q4_K_M` | Multi-page MSA contract risk review |

---

## 4. 5-Language Quick Reference (EN · ZH · ES · DE · JA)

- **🇺🇸 English (EN)**: Run `--doctor` first to verify port `11434` and Docker host-gateway mapping, then run `search` for instant zero-API local lookup.
- **🇪🇸 Español (ES)**: Ejecuta `--doctor` para verificar el puerto local `11434` y el puente Docker (`host.docker.internal`), y prueba `search` sin conexión ni claves API.
- **🇩🇪 Deutsch (DE)**: Starte `--doctor` zur Prüfung von Port `11434` und der Docker-Host-Bridge; nutze `search` für sofortige Offline-Suche ohne Cloud-API-Kosten.
- **🇯🇵 日本語 (JA)**：`--doctor` でローカルポート `11434` と Docker ブリッジ設定を診断し、`search` でクラウド API 不要のオフライン検索を体験できます。

---

## 5. Free Mini vs. Full LocalDoc Vault Pro ($69) / Team ($99)

| Capability | Mini (Free `$0+`) | Pro Commercial (`$69`) | Team 5-Seat (`$99`) |
| :--- | :---: | :---: | :---: |
| Zero-dependency Python 3.9+ `--doctor` + Docker Fix | Included | Included | Included |
| Lightweight folder BM25 trial search | Included | Included | Included |
| Persistent SQLite Vault + SHA-256 Incremental Index | — | **Included** | **Included** |
| Hybrid BM25 + Semantic RRF + Local Ollama Embeddings | — | **Included** | **Included** |
| Strict JSON Schema Validator + Auto-Retry + Fallback | — | **Included** | **Included** |
| 5 Anonymized Business Fixtures + 16 Automated Tests | — | **Included** | **Included** |
| Commercial Client Project License + Stripe Tax Invoice | — | **1 Operator** | **5 Seats** |

**Claim your launch offer here:**  
[https://laabe-studio.pages.dev/products/localdoc-vault?ref=gr-mini&coupon=LAUNCH20](https://laabe-studio.pages.dev/products/localdoc-vault?ref=gr-mini&coupon=LAUNCH20)
