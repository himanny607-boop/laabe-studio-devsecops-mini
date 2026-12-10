# MCPShield Mini — Free Zero-Dependency Offline MCP Tool Poisoning Scanner ($0+)

**Gumroad Product #35** | **License:** MIT | **Vendor:** QuanTong Master Inc (Brand: Laabe Studio)

Single-file Python 3.11+ offline scanner that catches the **8 most dangerous Model Context Protocol (MCP) tool poisoning & schema flaws (`MCPM001`–`MCPM008`)** in 1 second with zero `pip` dependencies.

## Quick Start

```bash
# Scan poisoned sample MCP tools/list JSON
python3 mcpshield_mini.py sample_poisoned_mcp_tools.json

# Scan hardened sample (Grade A+ 100/100) with CI strict mode
python3 mcpshield_mini.py sample_hardened_mcp_tools.json --strict

# Export JSON or Markdown report
python3 mcpshield_mini.py sample_poisoned_mcp_tools.json --format json
python3 mcpshield_mini.py sample_poisoned_mcp_tools.json --format markdown

# Run all 30 offline unit tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_mcpshield_mini.py -v
```

## Upgrade to Full Pro & Enterprise Governance

- **MCPShield Pro (`LS-60`, `$99` One-Time — 60th Milestone AI Agent Security Edition)**: 28 rules (`MCP001`–`MCP028`), Rug-Pull cross-version diffing (`--baseline`), Python/TypeScript MCP Server source AST scanning, `mcp.json` secrets & unpinned `npx -y` supply-chain audit, custom enterprise policy JSON, and **SARIF 2.1.0** for GitHub Code Scanning.
- **Laabe Complete 500-SKU Enterprise Master Vault (`LS-57`, `$399` One-Time, 25 Seats)**: All security CLIs, unified SARIF aggregator, and 25-seat offline governance ledger.
