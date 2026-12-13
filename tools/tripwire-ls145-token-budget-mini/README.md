# TokenBudgetGuard Mini (MIT Open-Source Companion for `LS-145` `$19`)

Zero-dependency Python 3.11+ offline demo scanner checking **6 core rules (`TBM001`–`TBM006`)** for `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*.mdc`, and `SKILL.md` context bloat.

> Need the full **25 Production `SKILL.md` Modules + 5 Scoped `.mdc` Rules + 16-Rule Token Budget Guard Pro CLI (SARIF 2.1.0 / Dark HTML / Policy Gate) + QuickStart PDF**?  
> Upgrade to **`LS-145` (`$19` one-time buyout)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B token_budget_mini.py sample_bloated_claude.md --format text
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
