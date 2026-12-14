# FinOps Kubernetes GPU Idle Waste & Spot Autoscale Mini (`LS-218` MIT Companion)

8-rule (`GPUM001`–`GPUM008`) zero-dependency Python 3.11+ offline validator for DCGM idle GPU reclaim, NVIDIA MIG slicing, Spot 120s checkpoint drain, Karpenter scale-to-zero, GPU taints, and `--check-spot`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_gpu_finops_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_gpu_finops_mini.py --check-spot 120 35 10 4
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_k8s_gpu_finops_mini.py
```

Need **22 rules (`GPU001`–`GPU022`)**, SARIF 2.1.0, `--estimate-waste`, `--check-spot-eviction`, Python + TypeScript Starters & Offline Workbench? Upgrade to **`LS-218` (`$19`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for 20% OFF).
