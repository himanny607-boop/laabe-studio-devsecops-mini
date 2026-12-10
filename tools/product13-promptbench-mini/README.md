# PromptBench Mini (Product13, Free `$0+`) — 5-Language Quickstart

> **Brand**: Laabe Studio (QuanTong Master Inc) | **Upgrade Store**: `https://laabe-studio.pages.dev/` | **Support**: `quantong100001@gmail.com`

## Quickstart (EN / JA / DE / ES / FR)

- **EN**: Run 3 core offline LLM output regression checks (required/forbidden substrings, JSON validity & required keys, latency SLA & char budget) and export an offline HTML sample report.

### Run in 2 Seconds
```bash
# Instant offline demo + standalone HTML report
PYTHONDONTWRITEBYTECODE=1 python3 -B promptbench_mini.py --demo --html-report mini_report.html

# Check your own JSONL file
PYTHONDONTWRITEBYTECODE=1 python3 -B promptbench_mini.py sample_cases.jsonl --html-report sample_report.html

# Run 8 automated unit tests (100% PASS)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```

### Mini (`$0+` Free) vs. PromptBench Pro (`LS-13`, `$69` One-Time)

| Capability | PromptBench Mini (`$0+`) | PromptBench Pro (`LS-13`, `$69`) |
| :--- | :---: | :---: |
| 3 Core Offline Checks (Substrings, JSON Keys, Latency/Chars) | Yes | Yes |
| Offline Single-File HTML Report | Sample Report | Full Interactive Diff Dashboard + SVG Charts |
| Live Local Ollama (`/api/chat`) & OpenAI-Compatible Runners | — | Yes |
| Full Pure-Python JSON Schema Validator | — | Yes |
| P50 / P95 / P99 Latency & Tokens/sec (TPS) Telemetry | — | Yes |
| Persistent SQLite Run History & Baseline Regression CI Gate | — | Yes |
| Automated Unit Tests | 8 Tests | 28 Tests |

Upgrade anytime at **https://laabe-studio.pages.dev/**.
