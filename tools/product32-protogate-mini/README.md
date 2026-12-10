# ProtoGate Mini — Free Single-File Zero-Dependency Offline Protobuf Scanner

**Gumroad Product #32** | **Version:** `1.0.0` | **License:** MIT (Free Forever)
**Vendor:** QuanTong Master Inc (Brand: Laabe Studio) | **Website:** https://laabe-studio.pages.dev/

---

## Overview

**ProtoGate Mini** is a single-file Python 3.11+ CLI (`protogate_mini.py`) that audits `.proto` files and detects wire-breaking changes **100% offline** with **zero external dependencies** and **no `protoc` binary required**.

### Built-In 8 Core Checks (`PGM001`–`PGM008`)

1. `PGM001` — Missing explicit `syntax = "proto3";` or `edition = "2023";` declaration
2. `PGM002` — Duplicate field numbers inside a message
3. `PGM003` — Field tag inside Protobuf reserved range `19000–19999` or out of bounds
4. `PGM004` — Field number or name colliding with active `reserved` declarations
5. `PGM005` — Enum missing `<PREFIX>_UNSPECIFIED = 0` default value
6. `PGM006` — Sensitive/PII field (`password`, `token`, `secret`, `ssn`, etc.) missing `[debug_redact = true]` or `// @sensitive REDACTED`
7. `PGM007` — Breaking diff: field or message deleted without adding `reserved` tombstone
8. `PGM008` — Breaking diff: incompatible wire type (`VARINT`/`I64`/`LEN`/`I32`) or gRPC RPC signature change

---

## Quick Start

```bash
# 1. Lint the clean baseline schema (100.00 / Grade A)
python3 protogate_mini.py sample_v1.proto --strict

# 2. Run a Baseline <-> Candidate breaking-change diff triggering all 8 checks
python3 protogate_mini.py sample_v2_breaking.proto --baseline sample_v1.proto

# 3. Export JSON or Markdown for CI logs
python3 protogate_mini.py sample_v2_breaking.proto --baseline sample_v1.proto --format markdown

# 4. Run all 30 automated unit tests offline
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_protogate_mini.py -v
```

---

## Upgrade Path (One-Time Perpetual Commercial Licenses — Zero Subscriptions)

- **ProtoGate Pro (`LS-51`, `$89` One-Time)**: Full `.proto` v2/v3/Edition 2023 recursive-descent AST engine with **24 production rules (`PG001`–`PG024`)**, ZigZag/semantic type compatibility matrix, `oneof`/`optional`/`repeated`/`map` cardinality checks, directory-wide diffing, custom policy JSON, **SARIF 2.1.0**, and **62 automated tests**.
- **RegoGuard Pro (`LS-52`, `$99` One-Time)**: Pure-Python offline **OPA Rego v0/v1** security & migration audit CLI (`24 rules RG001–RG024`) catching Fail-Open defaults, unverified `io.jwt.decode`, `http.send` SSRF, OPA v1 `if`/`contains` breaks, Mock `input` coverage gaps, and multi-policy directory conflicts (**65 automated tests**).
- **Laabe Complete Enterprise Vault (`LS-34`, `$299` One-Time, 25-Seat Enterprise License)**: All **52** Laabe Studio DevSecOps CLI tools under one perpetual 25-seat corporate license at **https://laabe-studio.pages.dev/**.
