# SQLiteVault Mini (`Product 18`) — 5-Language Quick Start Guide

> **Free Zero-Dependency Python 3.9+ CLI** · SQLite Integrity Check, Table/Index Overview & Verified Atomic SHA-256 Snapshots  
> **Official Storefront**: https://laabe-studio.pages.dev/ | **Free Browser Tools**: https://laabe-studio.pages.dev/tools/  
> **Pro Upgrade**: **SQLiteVault Pro (`LS-23`, `$89`)** & **Laabe Complete Enterprise Vault (`LS-20`, `$199`)**

---

## 🇬🇧 English — Quick Start

```bash
# Instant offline demo (generates sample DB, checks integrity & writes verified SHA-256 snapshot)
python3 sqlitevault_mini.py --demo --json

# Check any SQLite database and print Markdown report
python3 sqlitevault_mini.py ./app.sqlite --markdown

# Take an atomic verified online snapshot and print its SHA-256 digest
python3 sqlitevault_mini.py ./app.sqlite --snapshot ./backups/app_snap.sqlite --json

# Run bundled 20-test verification suite
PYTHONDONTWRITEBYTECODE=1 python3 -B -W error::ResourceWarning -m unittest discover -s tests -v
```

**Need full production SRE coverage?** Upgrade to **SQLiteVault Pro (`LS-23`, `$89` one-time)** for `EXPLAIN QUERY PLAN` full-scan detection + `CREATE INDEX` recommendations, WAL bloat & redundant index audits, `VACUUM` disk-headroom planning, `--strict` CI exit codes, and zero-external-link dark HTML SVG dashboards: https://laabe-studio.pages.dev/

---


**SQLiteVault Mini** 是 100% 离线、零第三方依赖的 Python 3.9+ 免费 SQLite 体检与原子快照 CLI：
- 一键执行 `PRAGMA integrity_check` 与文件头校验；
- 自动汇总 WAL 模式、页大小、碎片率、全表行数与索引清单；
- 支持 `--snapshot` 通过 SQLite 在线备份 API 生成经完整性验证的原子快照并输出 SHA-256；
- 支持 `--demo` 一键演示，以及 `--json` / `--markdown` 报告导出。

```bash
python3 sqlitevault_mini.py --demo --markdown
python3 sqlitevault_mini.py ./app.sqlite --snapshot ./app_snap.sqlite --json
```

> 想要 **EXPLAIN QUERY PLAN 索引优化顾问、冗余索引/外键审计、VACUUM 容量规划、--strict CI 门禁与零外链深色 HTML SVG 仪表盘**？欢迎前往官网升级 **SQLiteVault Pro (`LS-23`, `$89`)** 或 **LS-20 企业大满贯 (`$199`)**：https://laabe-studio.pages.dev/ （另有免费在线工具站：https://laabe-studio.pages.dev/tools/）。

---

## 🇯🇵 日本語 — クイックスタート

**SQLiteVault Mini** は、外部ライブラリ不要（Python 3.9+ 標準ライブラリのみ）で動作する無料の SQLite 整合性チェック＆アトミック SHA-256 スナップショット CLI です。

```bash
python3 sqlitevault_mini.py --demo --json
python3 sqlitevault_mini.py ./app.sqlite --snapshot ./app_snap.sqlite --markdown
```

`EXPLAIN QUERY PLAN` 診断、VACUUM 容量試算、`--strict` CI 連携、ダーク HTML SVG ダッシュボードが必要な場合は **SQLiteVault Pro (`LS-23`, `$89`)** をご覧ください：https://laabe-studio.pages.dev/

---

## 🇩🇪 Deutsch — Schnellstart

**SQLiteVault Mini** ist ein kostenloses Python-3.9+-CLI ohne externe Abhängigkeiten für schnelle SQLite-Integritätsprüfungen, Tabellen-/Index-Übersichten und atomare SHA-256-Snapshots.

```bash
python3 sqlitevault_mini.py --demo --markdown
python3 sqlitevault_mini.py ./app.sqlite --snapshot ./app_snap.sqlite --json
```

Für `EXPLAIN QUERY PLAN`-Diagnosen, VACUUM-Kapazitätsplanung und Dark-HTML-SVG-Dashboards: **SQLiteVault Pro (`LS-23`, `$89`)** auf https://laabe-studio.pages.dev/

---

## 🇪🇸 Español — Inicio Rápido

**SQLiteVault Mini** es una herramienta CLI gratuita en Python 3.9+ sin dependencias para verificar integridad de SQLite, revisar tablas/índices y crear copias atómicas con SHA-256.

```bash
python3 sqlitevault_mini.py --demo --json
python3 sqlitevault_mini.py ./app.sqlite --snapshot ./app_snap.sqlite --markdown
```

Actualiza a **SQLiteVault Pro (`LS-23`, `$89`)** para diagnósticos `EXPLAIN QUERY PLAN`, planificación `VACUUM`, puertas CI `--strict` y paneles HTML oscuros con SVG: https://laabe-studio.pages.dev/
