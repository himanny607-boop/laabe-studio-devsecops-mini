# TFOpenTofuPolicy Mini (MIT Open-Source Companion for `LS-189`)

Zero-dependency Python 3.11+ offline validator (8 core rules `TFOM001`–`TFOM008` + `--diff-drift` state drift checker).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B tf_opentofu_policy_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full commercial pack?** Upgrade to **`LS-189` (`$24`)** — 24-Rule Py+TS OpenTofu & Terraform State Drift, Secret Scan & OPA Policy Gate Kit at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
