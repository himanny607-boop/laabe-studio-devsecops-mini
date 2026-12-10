# SitePulse Mini (SKU: Product20, Free `$0+` PWYW) — 5-Language Quickstart

> **SKU**: `Product20` · **Brand**: Laabe Studio (QuanTong Master Inc)  
> **Runtime**: Pure Python 3.9+ Standard Library · **Zero `pip install`** · **100% Offline**  
> **Verification**: 22 Automated Unit Tests (`tests/test_sitepulse_mini.py`, Zero `ResourceWarning`)  
> **Upgrade & Catalog**: https://laabe-studio.pages.dev/ · **Free Online Tools**: https://laabe-studio.pages.dev/tools/

---

## 1. English (EN) — Quickstart

**SitePulse Mini** audits local static HTML sites or single HTML files for Meta tags, Open Graph metadata, JSON-LD syntax, and broken internal relative links / `#anchor` fragments — 100% offline with zero third-party packages.

```bash
# 1. Run instant self-contained offline demo
PYTHONDONTWRITEBYTECODE=1 python3 -B sitepulse_mini.py --demo --markdown

# 2. Audit your static site build folder (JSON or Markdown)
PYTHONDONTWRITEBYTECODE=1 python3 -B sitepulse_mini.py ./dist --markdown --out audit_report.md
PYTHONDONTWRITEBYTECODE=1 python3 -B sitepulse_mini.py ./dist --json --strict

# 3. Verify all 22 bundled unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -W error::ResourceWarning -m unittest discover -s tests -v
```

Need `sitemap.xml`/`robots.txt` validation, zero-CDN hygiene, orphan page crawl & dark HTML SVG dashboards? Upgrade to **SitePulse Pro (`LS-27`, `$89`)** or the **10-Seat 250-SKU Agency Vault (`LS-28`, `$249`)** at https://laabe-studio.pages.dev/.

---


**SitePulse Mini（`Product20` 免费版）** 是一款纯 Python 3.9+ 标准库零依赖的离线静态 HTML 体检脚本，支持一键检测 Meta/OG/JSON-LD 元数据质量、相对内链与 `#anchor` 锚点断链，并支持 `--demo`、`--json`、`--markdown` 与 `--strict`（失败退出码 `2`）。更多进阶能力（Sitemap 校验、零外链 CDN 审计、暗黑 SVG 仪表盘）请访问 https://laabe-studio.pages.dev/ 了解 **SitePulse Pro (`LS-27`, `$89`)** 与 **10 席大满贯 (`LS-28`, `$249`)**。

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B sitepulse_mini.py --demo --markdown
```

---

## 3. 日本語 (JA) — クイックスタート

**SitePulse Mini (`Product20`)** は、Python 3.9+ 標準ライブラリのみで完全オフライン動作する無料 HTML Meta・OG・JSON-LD・相対リンク／`#anchor` リンク切れチェック CLI です。Pro 版 (`LS-27`, `$89`) や 10 シート版 (`LS-28`, `$249`) は https://laabe-studio.pages.dev/ をご覧ください。

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B sitepulse_mini.py --demo --markdown
```

---

## 4. Deutsch (DE) — Schnellstart

**SitePulse Mini (`Product20`)** prüft statische HTML-Seiten vollständig offline ohne Drittanbieter-Pakete auf Meta-Tags, Open Graph, JSON-LD sowie defekte interne Links und `#anchor`-Ziele (`--strict` Exit-Code `2`). Pro-Upgrades (`LS-27`, `LS-28`): https://laabe-studio.pages.dev/.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B sitepulse_mini.py --demo --markdown
```

---

## 5. Español (ES) — Inicio Rápido

**SitePulse Mini (`Product20`)** audita sitios HTML estáticos 100% sin conexión con Python 3.9+ estándar: revisa Meta, Open Graph, JSON-LD y enlaces internos o anclas `#id` rotas (`--strict` código `2`). Mejora a **SitePulse Pro (`LS-27`)** o **Agency Vault (`LS-28`)** en https://laabe-studio.pages.dev/.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B sitepulse_mini.py --demo --markdown
```
