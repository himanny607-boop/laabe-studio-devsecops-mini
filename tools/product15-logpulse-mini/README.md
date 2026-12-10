# LogPulse Mini v1.0 — 5-Language Quickstart Guide (EN / JA / DE / ES / FR)

> **SKU**: `Product15` (`$0+` Free PWYW) | **Brand**: Laabe Studio (QuanTong Master Inc)  
> **Official Storefront**: https://laabe-studio.pages.dev/ | **Free Tools**: https://laabe-studio.pages.dev/tools/  
> **Support**: `quantong100001@gmail.com`

---

## English (EN)

**LogPulse Mini** is a free, zero-dependency Python 3.9+ offline log health-check CLI for Nginx Combined and JSONL streams (including `.gz` archives).

```bash
# Run built-in demo and export JSON + Markdown health reports
PYTHONDONTWRITEBYTECODE=1 python3 -B logpulse_mini.py --demo --out-json report.json --out-md report.md

# Audit your own Nginx or JSONL logs
PYTHONDONTWRITEBYTECODE=1 python3 -B logpulse_mini.py /var/log/nginx/access.log --out-md health.md

# Run all 14 unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```

**Upgrade Anytime at https://laabe-studio.pages.dev/:**
- **LogPulse Pro (`LS-17`, `$79`)**: Syslog RFC 3164/5424, P50/P95/P99 latency percentiles, Z-score 5xx/4xx/IP anomaly engine, SQLite historical trend store, `--strict` CI gates & zero-external-link dark HTML SVG dashboards.
- **Laabe Complete Master Vault (`LS-12`, `$149`)**: Unlock our flagship multi-toolkit bundle for indie developers and SREs.

---

## 日本語 (JA)

**LogPulse Mini** は Python 3.9+ 標準ライブラリのみで動作する無料のオフラインログ診断 CLI です。Nginx Combined および JSONL（`.gz` 対応）からステータスコード分布、遅いエンドポイント Top 10、5xx エラー要約を JSON / Markdown で出力します。

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B logpulse_mini.py --demo --out-json report.json --out-md report.md
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```
上位版 **LogPulse Pro (`LS-17`, `$79`)** および **Complete Master Vault (`LS-12`, `$149`)** は https://laabe-studio.pages.dev/ にて公開中。

---

## Deutsch (DE)

**LogPulse Mini** ist ein kostenloses, abhängigkeitsfreies Python-3.9+-CLI zur Offline-Auswertung von Nginx-Combined- und JSONL-Logs (inkl. `.gz`). Es liefert Statuscode-Verteilungen, die Top-10 der langsamsten Endpunkte und eine 5xx-Fehlerübersicht als JSON oder Markdown.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B logpulse_mini.py --demo --out-json report.json --out-md report.md
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```
Upgrade auf **LogPulse Pro (`LS-17`, `$79`)** oder **Complete Master Vault (`LS-12`, `$149`)**: https://laabe-studio.pages.dev/

---

## Español (ES)

**LogPulse Mini** es una CLI gratuita en Python 3.9+ sin dependencias para diagnosticar registros Nginx Combined y JSONL (`.gz` incluido). Genera distribución de códigos HTTP, Top-10 endpoints lentos y resumen de errores 5xx en JSON y Markdown.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B logpulse_mini.py --demo --out-json report.json --out-md report.md
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```
Actualiza a **LogPulse Pro (`LS-17`, `$79`)** o **Complete Master Vault (`LS-12`, `$149`)** en https://laabe-studio.pages.dev/

---

## Français (FR)

**LogPulse Mini** est un outil CLI gratuit Python 3.9+ sans dépendance pour auditer hors ligne les logs Nginx Combined et JSONL (dont `.gz`). Il extrait la répartition des codes HTTP, le Top-10 des routes lentes et le résumé des erreurs 5xx en JSON et Markdown.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B logpulse_mini.py --demo --out-json report.json --out-md report.md
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```
Passez à **LogPulse Pro (`LS-17`, `$79`)** ou **Complete Master Vault (`LS-12`, `$149`)** sur https://laabe-studio.pages.dev/
