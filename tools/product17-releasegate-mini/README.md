# ReleaseGate Mini (`Product 17`) — 5-Language Quickstart Guide

> **Free (`$0+` PWYW) Offline ZIP Integrity, SHA-256 Manifest & Dual-Directory Mirror Diff CLI**  
> **Brand**: Laabe Studio (QuanTong Master Inc) | **Storefront**: `https://laabe-studio.pages.dev/` | **Free Web Tools**: `https://laabe-studio.pages.dev/tools/`

---

## English (EN)
**ReleaseGate Mini** (`releasegate_mini.py`) is a free, zero-dependency Python 3.9+ CLI for checking ZIP CRC integrity & junk-file hygiene (`.pyc`, `.DS_Store`, `__MACOSX`, path traversal), generating deterministic `SHA256SUMS.txt` manifests, and diffing two mirror directories via SHA-256.

```bash
# Built-in offline demo with JSON, Markdown & SHA256SUMS exports
PYTHONDONTWRITEBYTECODE=1 python3 -B releasegate_mini.py --demo --out-json demo.json --out-md demo.md --out-sums SHA256SUMS.txt

# Audit a ZIP + compare two directories
PYTHONDONTWRITEBYTECODE=1 python3 -B releasegate_mini.py --zip ./release.zip --compare ./track_a ./track_b --out-md summary.md

# Run all 18 unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```
Need POSIX `0700`/`0600` locks, static compliance scanning, SQLite audit ledgers, `--strict` CI gates & dark HTML SVG certificates? Upgrade to **ReleaseGate Pro (`LS-21`, `$79`)** or **Enterprise Vault (`LS-20`, `$199`)** at `https://laabe-studio.pages.dev/`.

---

## 日本語 (JA)
**ReleaseGate Mini** は外部依存ゼロ・Python 3.9+ で動作する無料オフラインリリース点検 CLI です。ZIP 破損・`.pyc`/`.DS_Store` 混入チェック、`SHA256SUMS.txt` 生成、2ディレクトリ間の SHA-256 差分比較を実行できます。

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B releasegate_mini.py --demo --out-md demo.md
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```

---

## Deutsch (DE)
**ReleaseGate Mini** ist ein kostenloses, abhängigkeitsfreies Python-3.9+-CLI zur Offline-Prüfung von ZIP-Integrität (ohne `.pyc`/`.DS_Store`), zur `SHA256SUMS.txt`-Erzeugung und zum SHA-256-Vergleich zweier Verzeichnisse.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B releasegate_mini.py --demo --out-md demo.md
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```

---

## Español (ES)
**ReleaseGate Mini** es una CLI gratuita sin dependencias en Python 3.9+ para auditar la integridad de archivos ZIP (cero `.pyc`/`.DS_Store`), generar manifiestos `SHA256SUMS.txt` y comparar directorios espejo mediante SHA-256.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B releasegate_mini.py --demo --out-md demo.md
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```

---

## Français (FR)
**ReleaseGate Mini** est un outil CLI gratuit Python 3.9+ sans dépendance pour vérifier l'intégrité des archives ZIP (zéro `.pyc`/`.DS_Store`), générer des manifestes `SHA256SUMS.txt` et comparer deux répertoires miroirs par SHA-256.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B releasegate_mini.py --demo --out-md demo.md
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```
