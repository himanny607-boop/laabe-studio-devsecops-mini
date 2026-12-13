# MCPScaffoldGuardrail Mini (MIT Open-Source Companion for `LS-175` `$29`)

Zero-dependency Python 3.11+ offline validator checking **8 core MCP Server & Tool-Poisoning rules (`MCGM001`–`MCGM008`)** plus deterministic SHA-256 tool manifest fingerprinting.

> Need the full **26-Rule Production MCP Auditor CLI (`MCPG001`–`MCPG026` with SARIF 2.1.0 & Offline HTML), Python + TypeScript Guardrailed MCP Server Starters, Manifest Lock Sign/Verify CLI & Zero-CDN Workbench**?
> Upgrade to **`LS-175` (`$29` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B mcp_scaffold_guardrail_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
