# K8sFinOpsEviction Mini (MIT Open-Source Companion for `LS-173` `$24`)

Zero-dependency Python 3.11+ offline validator checking **8 core Kubernetes FinOps, HPA/VPA & Spot Eviction rules (`KFGM001`–`KFGM008`)** plus a P95 right-sizing helper.

> Need the full **24-Rule K8s FinOps & Spot Guardrail CLI (`KFG001`–`KFG024` with SARIF 2.1.0 & Offline HTML), P95 Spot/On-Demand Savings Engine, Hardened HPA/VPA/PDB/Karpenter YAML, Py/TS Scorers & Zero-CDN Calculator**?
> Upgrade to **`LS-173` (`$24` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_finops_eviction_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
