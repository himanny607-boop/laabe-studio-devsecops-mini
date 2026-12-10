# DocForge Mini — Free EPUB 3.0 Preflight & KDP Fee CLI (`Product14`)

> **Zero-Dependency Python 3.9+ Free CLI** · Instant EPUB 3.0 `mimetype` / OPF / ZIP preflight validation + Amazon KDP `$0.15/MB` delivery fee calculator.
> Upgrade to **DocForge Pro (`LS-15`, `$79`)** or **EPUB3 QA Studio (`LS-04`, `$79`)** at https://laabe-studio.pages.dev/ · Support: `quantong100001@gmail.com`

---

## English (EN) — Quickstart
```bash
# Run offline demo + generate zero-external-link HTML report
PYTHONDONTWRITEBYTECODE=1 python3 -B docforge_mini.py --demo --price 9.99 --html-report preflight.html

# Preflight any local .epub file & audit KDP delivery fee
PYTHONDONTWRITEBYTECODE=1 python3 -B docforge_mini.py --epub my_book.epub --price 9.99

# Quick KDP $0.15/MB fee check by file size
PYTHONDONTWRITEBYTECODE=1 python3 -B docforge_mini.py --size-mb 6.5 --price 4.99

# Run all 10 unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```

## 日本語 (JA)
Python 3.9+ 標準ライブラリのみで EPUB 3.0 の `mimetype` 無圧縮チェック・OPF・ZIP 整合性検証と Amazon KDP `$0.15/MB` 配信コスト計算を実行します。フル機能版 **DocForge Pro (`LS-15`, `$79`)** / **LS-04 (`$79`)** は https://laabe-studio.pages.dev/ にて提供中。

## Deutsch (DE)
Prüft EPUB-3.0-Dateien (`mimetype` unkomprimiert an erster Stelle, `content.opf`, ZIP-Integrität) und berechnet KDP-`$0.15/MB`-Lieferkosten komplett offline ohne `pip install`. Upgrade auf **DocForge Pro (`LS-15`, `$79`)** unter https://laabe-studio.pages.dev/.

## Español (ES)
Valida archivos EPUB 3.0 (`mimetype` sin compresión, `content.opf`, integridad ZIP) y calcula la tarifa de entrega KDP de `$0.15/MB` sin dependencias externas. Actualiza a **DocForge Pro (`LS-15`, `$79`)** en https://laabe-studio.pages.dev/.

## Français (FR)
Vérifie vos fichiers EPUB 3.0 (`mimetype` non compressé en entrée 0, `content.opf`, intégrité ZIP) et calcule les frais de livraison KDP de `$0.15/MB` hors ligne. Passez à **DocForge Pro (`LS-15`, `$79`)** sur https://laabe-studio.pages.dev/.
