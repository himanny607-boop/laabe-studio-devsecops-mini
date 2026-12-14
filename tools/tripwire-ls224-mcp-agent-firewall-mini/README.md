# Enterprise MCP Server & AI Agent Tool-Use Firewall Mini (`LS-224` MIT Companion)

8-rule (`MCPFM001`–`MCPFM008`) zero-dependency Python 3.11+ offline MCP security validator & static prompt injection, secret exfiltration, SSRF and path-traversal inspector (`--inspect-text`).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B mcp_agent_firewall_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B mcp_agent_firewall_mini.py --inspect-text 'http://169.254.169.254/latest'
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_mcp_agent_firewall_mini.py
```

Need **28 rules (`MCPF001`–`MCPF028`)**, SHA-256 rug-pull tool pin verification, SARIF 2.1.0 & Py/TS Redactors? Upgrade to **`LS-224` (`$29`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
