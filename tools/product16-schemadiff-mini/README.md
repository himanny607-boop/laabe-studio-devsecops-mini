# SchemaDiff Mini (Product 16 — `$0+` Free Edition) — 5-Language Quickstart

> **Brand**: Laabe Studio (QuanTong Master Inc)  
> **Free Online Tools**: https://laabe-studio.pages.dev/tools/  
> **Pro Upgrades (`LS-18 SchemaDiff Pro $99` & `LS-20 18-Toolkit Enterprise Vault $199`)**: https://laabe-studio.pages.dev/  
> **Runtime**: Pure Python 3.9+ Standard Library (Zero `pip install`, 100% Offline)  
> **Unit Tests**: 16 Automated Tests (`tests/test_schemadiff_mini.py`, 100% PASS)

---

## 1. English (EN)

**SchemaDiff Mini** is a free, zero-dependency Python 3.9+ CLI that summarizes **SQLite schemas (`.db`, `.sqlite`, `.sql` DDL)** with deterministic SHA-256 fingerprints and diffs **two CSV files' header contracts** (`SAFE` / `WARNING` / `BREAKING`) offline, exporting clean **JSON** and **Markdown** reports.

```bash
# Built-in SQLite + CSV demo
PYTHONDONTWRITEBYTECODE=1 python3 -B schemadiff_mini.py --demo --out-json demo.json --out-md demo.md

# Summarize a SQLite database or .sql DDL file
PYTHONDONTWRITEBYTECODE=1 python3 -B schemadiff_mini.py --sqlite schema.sql --out-md summary.md

# Diff two CSV header contracts
PYTHONDONTWRITEBYTECODE=1 python3 -B schemadiff_mini.py --csv-diff v1.csv v2.csv --out-json csv_diff.json --out-md csv_diff.md

# Run all 16 automated unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```

---

## 2. 日本語 (JA)

**SchemaDiff Mini** は Python 3.9+ 標準ライブラリのみで動作する無料のオフライン CLI です。SQLite（`.db` / `.sql` DDL）のテーブル構成・主キー・インデックス・SHA-256 指紋を瞬時に要約し、2 つの CSV ヘッダー契約（追加・削除・順序変更・重複・列幅不整合）を比較して JSON / Markdown レポートを出力します。完全版 `LS-18 SchemaDiff Pro ($99)` や 18 ツール統合 `LS-20 Enterprise Vault ($199)` は https://laabe-studio.pages.dev/ をご覧ください。

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B schemadiff_mini.py --demo --out-md demo_ja.md
```

---

## 3. Deutsch (DE)

**SchemaDiff Mini** ist eine kostenlose Python-3.9+-CLI ohne Drittanbieter-Pakete für Offline-SQLite-Schema-Übersichten (`.db`/`.sql`) mit SHA-256-Fingerabdruck sowie CSV-Header-Vertragsvergleiche (`SAFE`/`WARNING`/`BREAKING`) inkl. JSON- und Markdown-Export. Pro-Upgrades (`LS-18 $99` & `LS-20 $199`) auf https://laabe-studio.pages.dev/.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B schemadiff_mini.py --demo --out-json demo_de.json
```

---

## 4. Español (ES)

**SchemaDiff Mini** es una CLI gratuita en Python 3.9+ sin dependencias para resumir esquemas SQLite (`.db`/`.sql`) con huella SHA-256 y comparar contratos de encabezados entre dos CSV (`SAFE`/`WARNING`/`BREAKING`) exportando JSON y Markdown sin conexión. Descubre `LS-18 SchemaDiff Pro ($99)` y `LS-20 18-Toolkit Vault ($199)` en https://laabe-studio.pages.dev/.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B schemadiff_mini.py --demo --out-md demo_es.md
```

---

## 5. Français (FR)

**SchemaDiff Mini** est un outil CLI Python 3.9+ gratuit et sans dépendance permettant de résumer un schéma SQLite (`.db`/`.sql`) avec empreinte SHA-256 et de comparer les contrats d'en-têtes de deux CSV (`SAFE`/`WARNING`/`BREAKING`) hors ligne, avec export JSON et Markdown. Versions Pro (`LS-18 $99` & `LS-20 $199`) sur https://laabe-studio.pages.dev/.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B schemadiff_mini.py --demo --out-md demo_fr.md
```
