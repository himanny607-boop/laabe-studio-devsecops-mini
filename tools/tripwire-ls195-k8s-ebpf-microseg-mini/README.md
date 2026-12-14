# K8sEbpfMicroSeg Mini (MIT Open-Source Companion for `LS-195`)

Zero-dependency Python 3.11+ offline validator (8 core rules `K8EM001`–`K8EM008` + `--generate-policy`).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_ebpf_microseg_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full commercial pack?** Upgrade to **`LS-195` (`$29`)** — 26-Rule Py+TS K8s Multi-Tenant NetworkPolicy & Cilium eBPF Zero-Trust Micro-Segmentation Kit at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
