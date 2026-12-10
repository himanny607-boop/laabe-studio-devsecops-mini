# CostPulse Mini (Free Edition) — 5-Language Quick Start Guide

> **Free Offline LLM Token Cost Calculator & Cloud API vs Local Ollama Hardware Payback Estimator CLI**  
> **Brand**: Laabe Studio (QuanTong Master Inc) · **Official Storefront**: https://laabe-studio.pages.dev/ · **Free Tools**: https://laabe-studio.pages.dev/tools/  
> **Pro Upgrade**: CostPulse Pro (`LS-26`, `$99` One-Time) · **Enterprise Vault**: `LS-20` (`$199`, 5-Seat License) · **Support**: `quantong100001@gmail.com`

---

## English (EN)

### What It Does
**CostPulse Mini** is a zero-dependency Python 3.9+ CLI that audits your offline JSONL or CSV LLM token logs using exact `Decimal` pricing, quantifies prompt-cache savings, and estimates how fast a local Ollama workstation pays for itself versus monthly cloud API bills.

### Quick Start
```bash
# Instant offline demo (Markdown output)
python3 costpulse_mini.py --demo --markdown

# Analyze your own JSONL or CSV usage logs
python3 costpulse_mini.py --input usage.jsonl --markdown
python3 costpulse_mini.py --input usage.csv --json --output summary.json

# Quick Cloud API vs Local Ollama payback calculation
python3 costpulse_mini.py --monthly-cloud-usd 900 --hardware-usd 3200 --offload-pct 75 --markdown

# Run 20 bundled unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -W error::ResourceWarning -m unittest discover -s tests -v
```

### Need Full Team FinOps Automation?
Upgrade to **CostPulse Pro (`LS-26`, `$99` One-Time)** at https://laabe-studio.pages.dev/ for SQLite historical ledgers, per-team/per-feature attribution, leave-one-out Z-Score spend anomaly detection, monthly `--strict` budget CI gates, 36-month growth TCO curves, and zero-external-link dark HTML5 SVG dashboards.

---


### 功能简介
**CostPulse Mini（免费版）** 是一款纯离线、零第三方依赖的 Python 3.9+ 大模型 Token 成本核算与本地 Ollama 硬件回本周期估算器。支持 JSONL / CSV 日志解析、精确 `Decimal` 计费、提示词缓存节省统计以及云端 API 对比本地硬件的 12/36 个月净节省测算。

```bash
python3 costpulse_mini.py --demo --markdown
python3 costpulse_mini.py --input usage.jsonl --json
```
需要 SQLite 长期账本、Z-Score 费用飙升告警、团队月度预算 `--strict` 门禁与暗黑 SVG 财务仪表盘？欢迎升级 **CostPulse Pro (`LS-26`, `$99`)**：https://laabe-studio.pages.dev/ · 免费在线开发工具：https://laabe-studio.pages.dev/tools/

---

## 日本語 (JA)

### 概要
**CostPulse Mini** は、外部依存ゼロの Python 3.9+ 製オフライン LLM トークンコスト計算 & ローカル Ollama 回収期間見積もり CLI です。

```bash
python3 costpulse_mini.py --demo --markdown
```
SQLite 台帳・異常検知・予算ゲート・SVG ダッシュボード対応の **CostPulse Pro (`LS-26`, `$99`)** は https://laabe-studio.pages.dev/ をご覧ください。

---

## Deutsch (DE)

### Überblick
**CostPulse Mini** berechnet offline aus JSONL/CSV-Logs Ihre exakten LLM-Token-Kosten (`Decimal`), Prompt-Cache-Einsparungen und die Amortisationsdauer lokaler Ollama-Hardware.

```bash
python3 costpulse_mini.py --demo --markdown
```
Upgrade auf **CostPulse Pro (`LS-26`, `$99`)**: https://laabe-studio.pages.dev/

---

## Español (ES)

### Descripción
**CostPulse Mini** calcula costos exactos de tokens LLM (`Decimal`) desde archivos JSONL/CSV sin conexión y estima los meses de recuperación al migrar cargas a Ollama local.

```bash
python3 costpulse_mini.py --demo --markdown
```
Actualiza a **CostPulse Pro (`LS-26`, `$99`)** en https://laabe-studio.pages.dev/
