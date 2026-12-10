# LocalDoc Vault Mini — Sample Document Fixture (Fictional Demo)

- **Document ID**: MINI-DEMO-2026
- **Entity**: Northstar Demo Studio (Fictional)
- **Date**: 2026-12-01
- **Note**: 100% local offline document search verification fixture.

## Docker-to-Ollama Quick Tip
When running Python or n8n inside Docker on Linux/macOS/WSL2, never point containers to `localhost:11434`. Instead, map `extra_hosts: ["host.docker.internal:host-gateway"]` and set `OLLAMA_HOST=http://host.docker.internal:11434`.
